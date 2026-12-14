// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"errors"
	"regexp"
	"slices"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

var (
	directJobName = regexp.MustCompile(`^iori-job-[0-9a-f]{52}$`)
	creatorName   = regexp.MustCompile(`^[!-~]{1,253}$`)
)

// DirectJobApproval pins the deterministic Job name and the Kubernetes
// principal trusted to create its Pods. The owner proves the allocated Job UID
// separately using the durable run ledger and the Pod's admitted birth.
type DirectJobApproval struct {
	Name       string `json:"name"`
	Creator    string `json:"creator"`
	CreatorUID string `json:"creatorUid,omitempty"`
}

type podCreator struct {
	Username string `json:"username"`
	UID      string `json:"uid,omitempty"`
}

type podOwnerReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller bool   `json:"controller"`
}

func (j DirectJobApproval) valid() bool {
	return directJobName.MatchString(j.Name) && creatorName.MatchString(j.Creator) && j.Creator != "system:anonymous" &&
		(j.CreatorUID == "" || jwsv1.ValidID(j.CreatorUID))
}

func (j DirectJobApproval) checkAdmission(p, old pod, req request) error {
	if req.Operation == "CREATE" && (req.User.Username != j.Creator || (j.CreatorUID != "" && req.User.UID != j.CreatorUID)) {
		return errors.New("Job Pod CREATE requires the installed Kubernetes controller identity")
	}
	if req.Operation == "UPDATE" {
		before, oldOK := old.controllingOwner()
		after, currentOK := p.controllingOwner()
		if !oldOK || !currentOK || before != after {
			return errors.New("direct Job Pod controller is immutable")
		}
	}
	return nil
}

func (p pod) matchesDirectJob(job *DirectJobApproval) bool {
	if job == nil {
		return !slices.ContainsFunc(p.Metadata.Owners, func(ref podOwnerReference) bool {
			return ref.Controller && ref.Kind == "Job"
		})
	}
	owner, ok := p.controllingOwner()
	return ok && owner.APIVersion == "batch/v1" && owner.Kind == "Job" && owner.Name == job.Name &&
		jwsv1.ValidJTI(owner.UID) && owner.UID != p.Metadata.UID && p.Spec.RestartPolicy == "Never"
}

func (p pod) controllingOwner() (podOwnerReference, bool) {
	var owner podOwnerReference
	for _, ref := range p.Metadata.Owners {
		if !ref.Controller {
			continue
		}
		if owner.Controller {
			return podOwnerReference{}, false
		}
		owner = ref
	}
	return owner, owner.Controller
}
