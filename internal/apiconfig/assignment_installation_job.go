// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

type assignmentInstallationJob struct {
	TargetID string                           `json:"targetId"`
	Control  ReadOwner                        `json:"control,omitempty"`
	Native   *assignmentInstallationNativeJob `json:"native,omitempty"`
}

func (j *assignmentInstallationJob) open(cluster string, proofs AssignmentProof, budget time.Duration,
	claims *controllerEndpointClaims,
) (*assignmentcontroller.InstallationJobOwner, error) {
	if j == nil {
		return nil, nil
	}
	if j.TargetID == "" || !proofs.hasDedicatedJobProof(j.TargetID) {
		return nil, errors.New("installation Job owner requires dedicated proof keys for the exact Job fence")
	}
	if j.Native != nil {
		if j.Control != (ReadOwner{}) || j.TargetID != "native-jobs" || cluster != "iori-kind" {
			return nil, errors.New("native Job owner requires its exact Kind target and local control")
		}
		return nil, nil
	}
	trust, pin, err := loadControllerEndpoint(j.Control, budget)
	if err != nil {
		return nil, err
	}
	if !claimControllerEndpoint(pin, claims.origins, claims.identities) {
		return nil, errors.New("installation Job owner requires a distinct control origin and mTLS identity")
	}
	trust.Path, trust.RequestLimit, trust.ResponseLimit = ownercontrol.Path, 2<<20, 2<<20
	client, err := ownerhttp.New(trust)
	if err != nil {
		return nil, err
	}
	pin.Target = store.FenceTarget{Kind: "jobs", TargetID: j.TargetID}
	material, err := json.Marshal(pin)
	if err != nil {
		return nil, err
	}
	return &assignmentcontroller.InstallationJobOwner{
		TargetID: j.TargetID, ClusterID: cluster, Transport: client,
		Binding: fmt.Sprintf("sha256:%x", sha256.Sum256(material)),
	}, nil
}
