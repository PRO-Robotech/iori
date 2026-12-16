// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package nativeupdate checks an ordinary Deployment's main-resource UPDATE
// against its prepared Iori effect and authenticated native writer.
package nativeupdate

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

var (
	ErrInvalid  = errors.New("invalid native workload UPDATE")
	ErrMismatch = errors.New("native workload UPDATE differs from the prepared effect")
)

type GroupVersionKind struct{ Group, Version, Kind string }
type GroupVersionResource struct{ Group, Version, Resource string }

type User struct {
	Username, UID string
	Groups        []string
	Extra         map[string][]string
}

// Request projects an authenticated kube-apiserver AdmissionReview into the
// verifier. An installation invokes it only on the protected UPDATE route.
type Request struct {
	UID, Operation, Name, Namespace, Subresource, RequestSubresource string
	Kind                                                             GroupVersionKind
	Resource                                                         GroupVersionResource
	RequestKind                                                      *GroupVersionKind
	RequestResource                                                  *GroupVersionResource
	User                                                             User
	Object, OldObject                                                json.RawMessage
}

// Slot comes from trusted installation scope and confirmed creation evidence.
// Writer identifies the effect credential, including its Pod binding, rather
// than the projected credential used for the earlier CREATE.
type Slot struct {
	Object            workloadfence.Object
	ApplicationID     string
	ServiceAccountUID string
	CreationMarker    string
	Writer            kubeobserve.PreparedWorkloadCreateActor
	FieldManager      string
}

// AuthorizePreparedUpdate is implemented by workloadfence.Owner. It proves the
// current prepared effect around the pure matcher without consuming it.
type AuthorizePreparedUpdate func(context.Context, workloadfence.ObjectState, func(workloadfence.Patch) error) error

// Verify checks a validating admission UPDATE and the entire resulting object.
// Both live and dry-run callers are read-only. The transport authenticates the
// kube-apiserver and validates the AdmissionReview options before calling it.
func Verify(ctx context.Context, request Request, slot Slot, authorize AuthorizePreparedUpdate) error {
	if ctx == nil || authorize == nil || !request.matches(slot) {
		return ErrInvalid
	}

	old, err := decodeDeployment(request.OldObject, slot)
	if err != nil {
		return err
	}
	next, err := decodeDeployment(request.Object, slot)
	if err != nil {
		return err
	}
	// At validating admission the candidate still carries the compared storage
	// version. The storage write allocates a different version afterwards.
	if old.state.ResourceVersion != next.state.ResourceVersion || old.generation == math.MaxInt64 ||
		next.generation != old.generation+1 {
		return ErrMismatch
	}
	var compared, matched bool
	err = authorize(ctx, old.state, func(patch workloadfence.Patch) error {
		if compared {
			return ErrMismatch
		}
		compared = true
		if patch.Before != old.state {
			return ErrMismatch
		}
		if err := matchesEffect(old, next, slot, patch); err != nil {
			return err
		}
		matched = true
		return nil
	})
	if err != nil {
		return err
	}
	if !matched {
		return ErrMismatch
	}
	return ctx.Err()
}

func (r Request) matches(slot Slot) bool {
	gvk := GroupVersionKind{"apps", "v1", "Deployment"}
	gvr := GroupVersionResource{"apps", "v1", "deployments"}
	return r.Operation == "UPDATE" && r.Subresource == "" && r.RequestSubresource == "" &&
		r.Kind == gvk && r.Resource == gvr && (r.RequestKind == nil || *r.RequestKind == gvk) &&
		(r.RequestResource == nil || *r.RequestResource == gvr) && jwsv1.ValidJTI(r.UID) &&
		r.Name == slot.Object.Name && jwsv1.ValidEnvironmentID(r.Name) && r.Namespace == slot.Object.Namespace &&
		jwsv1.ValidID(r.Namespace) && jwsv1.ValidID(slot.Object.ClusterID) && jwsv1.ValidJTI(slot.Object.UID) &&
		jwsv1.ValidJTI(slot.Object.NamespaceUID) && jwsv1.ValidJTI(slot.ServiceAccountUID) &&
		jwsv1.ValidApplicationID(slot.ApplicationID) && r.User.matches(slot.Writer) &&
		jwsv1.ValidID(slot.FieldManager) && validCreationMarker(slot.CreationMarker)
}

func validCreationMarker(mark string) bool {
	digest, ok := strings.CutPrefix(mark, "sha256:")
	return ok && len(digest) == 64 && strings.Trim(digest, "0123456789abcdef") == ""
}

func (u User) matches(actor kubeobserve.PreparedWorkloadCreateActor) bool {
	const prefix = "authentication.kubernetes.io/"
	expectedGroups := []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:" + actor.Namespace}
	if !jwsv1.ValidID(actor.Namespace) || !jwsv1.ValidID(actor.ServiceAccount) || !jwsv1.ValidID(actor.PodName) ||
		!jwsv1.ValidJTI(actor.UID) || !jwsv1.ValidJTI(actor.PodUID) ||
		actor.Username != "system:serviceaccount:"+actor.Namespace+":"+actor.ServiceAccount ||
		u.Username != actor.Username || u.UID != actor.UID || len(u.Groups) != len(expectedGroups) ||
		!slices.Equal(slices.Sorted(slices.Values(u.Groups)), expectedGroups) ||
		!slices.Equal(u.Extra[prefix+"pod-name"], []string{actor.PodName}) ||
		!slices.Equal(u.Extra[prefix+"pod-uid"], []string{actor.PodUID}) {
		return false
	}
	credential, supplied := u.Extra[prefix+"credential-id"]
	if actor.CredentialID == "" {
		return !supplied
	}
	jti, ok := strings.CutPrefix(actor.CredentialID, "JTI=")
	return ok && jwsv1.ValidJTI(jti) && slices.Equal(credential, []string{actor.CredentialID})
}

type deployment struct {
	document, metadata, annotations, spec object
	state                                 workloadfence.ObjectState
	generation                            int64
}

func decodeDeployment(raw json.RawMessage, slot Slot) (deployment, error) {
	if len(raw) > 2<<20 {
		return deployment{}, ErrInvalid
	}
	document, err := nativecreate.DecodeObject(raw)
	if err != nil || document["kind"] != "Deployment" || document["apiVersion"] != "apps/v1" {
		return deployment{}, ErrInvalid
	}
	metadata, _ := document["metadata"].(object)
	annotations, _ := metadata["annotations"].(object)
	spec, _ := document["spec"].(object)
	template, _ := spec["template"].(object)
	pod, _ := template["spec"].(object)
	selector, _ := spec["selector"].(object)
	if metadata["name"] != slot.Object.Name || metadata["namespace"] != slot.Object.Namespace ||
		metadata["uid"] != slot.Object.UID || metadata["deletionTimestamp"] != nil || metadata["deletionGracePeriodSeconds"] != nil ||
		annotations[kubeobserve.WorkloadSlotIntentAnnotation] != slot.CreationMarker ||
		annotations[kubeobserve.WorkloadSlotNamespaceUIDAnnotation] != slot.Object.NamespaceUID ||
		annotations[kubeobserve.WorkloadSlotServiceAccountUIDAnnotation] != slot.ServiceAccountUID ||
		pod["serviceAccountName"] != slot.ApplicationID || len(selector) == 0 {
		return deployment{}, ErrMismatch
	}
	generationToken, _ := metadata["generation"].(json.Number)
	generation, err := generationToken.Int64()
	state := workloadfence.ObjectState{Object: slot.Object}
	state.ResourceVersion, _ = metadata["resourceVersion"].(string)
	state.Gate, _ = annotations[kubeobserve.WorkloadGateAnnotation].(string)
	state.Command, _ = annotations[kubeobserve.WorkloadCommandAnnotation].(string)
	if err != nil || generation <= 0 || state.ResourceVersion == "" || len(state.ResourceVersion) > 128 ||
		strings.TrimSpace(state.ResourceVersion) != state.ResourceVersion || state.Gate == "" || state.Command == "" {
		return deployment{}, ErrInvalid
	}
	return deployment{document: document, metadata: metadata, annotations: annotations, spec: spec, state: state, generation: generation}, nil
}

func matchesEffect(old, next deployment, slot Slot, patch workloadfence.Patch) error {
	if patch.Gate != next.state.Gate || patch.Command != next.state.Command ||
		!managedFieldsMatch(old.metadata["managedFields"], next.metadata["managedFields"], slot.FieldManager, patch) {
		return ErrMismatch
	}
	old.metadata["generation"] = json.Number(strconv.FormatInt(old.generation+1, 10))
	delete(old.metadata, "managedFields")
	delete(next.metadata, "managedFields")
	old.annotations[kubeobserve.WorkloadGateAnnotation] = patch.Gate
	old.annotations[kubeobserve.WorkloadCommandAnnotation] = patch.Command
	if patch.Workload == nil {
		if patch.Gate == patch.Before.Gate || patch.Gate == "bootstrap" || patch.Command != patch.Before.Command {
			return ErrMismatch
		}
	} else {
		if patch.Gate != patch.Before.Gate || !strings.HasPrefix(patch.Gate, "open-") || patch.Command == patch.Before.Command ||
			patch.Command == "none" || patch.Workload.Retire || patch.Workload.Deactivate || patch.Workload.Replicas < 0 {
			return ErrMismatch
		}
		template, err := expectedTemplate(patch.Workload.Template, slot.ApplicationID)
		if err != nil {
			return err
		}
		old.spec["replicas"] = json.Number(strconv.FormatInt(int64(patch.Workload.Replicas), 10))
		old.spec["template"] = template
	}
	if !reflect.DeepEqual(old.document, next.document) {
		return ErrMismatch
	}
	return nil
}
