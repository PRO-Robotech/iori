// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// DeploymentPodCandidate is a final CREATE accepted by this validating
// webhook. The exact same UID and shape must still be read from Kubernetes.
type DeploymentPodCandidate struct {
	Query        DirectDeploymentApprovalQuery `json:"query"`
	PodName      string                        `json:"podName"`
	PodUID       string                        `json:"podUid"`
	AdmissionUID string                        `json:"admissionUid"`
	ShapeDigest  string                        `json:"shapeDigest"`
	Creator      string                        `json:"creator"`
	CreatorUID   string                        `json:"creatorUid"`
}

// DeploymentPodWitness binds the final CREATE to the owner's verified plan
// selection and native parent identities. It contains no raw Pod or values.
type DeploymentPodWitness struct {
	Candidate              DeploymentPodCandidate `json:"candidate"`
	InstallationID         string                 `json:"installationId"`
	ClusterID              string                 `json:"clusterId"`
	ProjectID              string                 `json:"projectId"`
	TargetID               string                 `json:"targetId"`
	ComponentID            string                 `json:"componentId"`
	ProtectedTargetsDigest string                 `json:"protectedTargetsDigest"`
	NamespaceUID           string                 `json:"namespaceUid"`
	ServiceAccountUID      string                 `json:"serviceAccountUid"`
	DeploymentUID          string                 `json:"deploymentUid"`
	KanameServiceAccountID string                 `json:"kanameServiceAccountId"`
	KanameClientID         string                 `json:"kanameClientId"`
}

const deploymentPodWitnessDomain = "iori.deployment-pod-create.v1\x00"
const maxDeploymentPodWitnessBytes = 16 << 10

var errDeploymentPodWitness = errors.New("invalid Deployment Pod CREATE witness")

type signedDeploymentPodWitness struct {
	Witness   json.RawMessage `json:"witness"`
	Signature []byte          `json:"signature"`
}

func (r DeploymentPodCandidate) valid() bool {
	return r.Query.valid() && workloaddelivery.ValidConfigMapName(r.PodName) &&
		jwsv1.ValidJTI(r.PodUID) && r.PodUID != r.Query.ReplicaSetUID && jwsv1.ValidJTI(r.AdmissionUID) &&
		workloaddelivery.ValidMaterialDigest(r.ShapeDigest) &&
		r.Creator == "system:serviceaccount:kube-system:replicaset-controller" && jwsv1.ValidJTI(r.CreatorUID)
}

func (w DeploymentPodWitness) valid() bool {
	if !w.Candidate.valid() || !jwsv1.ValidID(w.InstallationID) || !jwsv1.ValidID(w.ClusterID) ||
		!ids.IsValid(w.ProjectID, "prj") || !jwsv1.ValidID(w.TargetID) || !namespaceName.MatchString(w.ComponentID) ||
		!workloaddelivery.ValidMaterialDigest(w.ProtectedTargetsDigest) ||
		!ids.IsValid(w.KanameServiceAccountID, "sva") || !ids.IsValid(w.KanameClientID, "soc") {
		return false
	}
	uids := []string{w.NamespaceUID, w.ServiceAccountUID, w.DeploymentUID, w.Candidate.Query.ReplicaSetUID, w.Candidate.PodUID, w.Candidate.CreatorUID}
	seen := make(map[string]bool, len(uids))
	for _, uid := range uids {
		if !jwsv1.ValidJTI(uid) || seen[uid] {
			return false
		}
		seen[uid] = true
	}
	return true
}

func SignDeploymentPodWitness(w DeploymentPodWitness, key ed25519.PrivateKey) ([]byte, error) {
	if !w.valid() || len(key) != ed25519.PrivateKeySize {
		return nil, errDeploymentPodWitness
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return nil, errDeploymentPodWitness
	}
	raw, err = jcs.Transform(raw)
	if err != nil {
		return nil, errDeploymentPodWitness
	}
	signature := ed25519.Sign(key, append([]byte(deploymentPodWitnessDomain), raw...))
	body, err := json.Marshal(signedDeploymentPodWitness{Witness: raw, Signature: signature})
	if err != nil {
		return nil, errDeploymentPodWitness
	}
	return jcs.Transform(body)
}

func VerifyDeploymentPodWitness(data []byte, key ed25519.PublicKey) (DeploymentPodWitness, error) {
	var signed signedDeploymentPodWitness
	var w DeploymentPodWitness
	if len(data) > maxDeploymentPodWitnessBytes || len(key) != ed25519.PublicKeySize ||
		!jwsv1.DecodeCanonical(data, &signed) ||
		!ed25519.Verify(key, append([]byte(deploymentPodWitnessDomain), signed.Witness...), signed.Signature) ||
		!jwsv1.DecodeCanonical(signed.Witness, &w) || !w.valid() {
		return DeploymentPodWitness{}, errDeploymentPodWitness
	}
	return w, nil
}

func (h *handler) registerDeploymentPod(ctx context.Context, req request, p pod, shape string) *status {
	if h.deploymentPods == nil || !p.requestsDirect() {
		return nil
	}
	if _, static := h.directApprovals[p.profileKey()][p.planKey()]; static {
		return nil
	}
	query, ok := p.deploymentApprovalQuery()
	candidate := DeploymentPodCandidate{Query: query, PodName: p.Metadata.Name, PodUID: p.Metadata.UID,
		AdmissionUID: req.UID, ShapeDigest: shape, Creator: req.User.Username, CreatorUID: req.User.UID}
	if !ok || !candidate.valid() {
		return denied("could not identify the final Deployment Pod CREATE")
	}
	if err := h.deploymentPods(ctx, candidate); err != nil || ctx.Err() != nil {
		return &status{Code: http.StatusServiceUnavailable, Reason: "ServiceUnavailable", Message: "could not confirm Deployment Pod registration"}
	}
	return nil
}
