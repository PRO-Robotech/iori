// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import "errors"

type assignmentInstallationJob struct {
	TargetID string                           `json:"targetId"`
	Control  ReadOwner                        `json:"control,omitempty"`
	Native   *assignmentInstallationNativeJob `json:"native,omitempty"`
}

func (j *assignmentInstallationJob) validate(cluster string, proofs AssignmentProof) error {
	if j == nil {
		return nil
	}
	if j.Native == nil || j.Control != (ReadOwner{}) {
		return errors.New("installation Job effect owner requires native configuration with no control endpoint")
	}
	if j.TargetID == "" || !proofs.hasDedicatedJobProof(j.TargetID) {
		return errors.New("installation Job owner requires dedicated proof keys for the exact Job fence")
	}
	if j.TargetID != "native-jobs" || cluster != "iori-kind" {
		return errors.New("native Job owner requires its exact Kind target and local control")
	}
	return nil
}
