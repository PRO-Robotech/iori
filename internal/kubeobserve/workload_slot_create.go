// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/google/uuid"
)

const (
	WorkloadSlotIntentAnnotation            = "iori.pro-robotech.io/workload-slot-intent"
	WorkloadSlotNamespaceUIDAnnotation      = "iori.pro-robotech.io/workload-slot-namespace-uid"
	WorkloadSlotServiceAccountUIDAnnotation = "iori.pro-robotech.io/workload-slot-service-account-uid"
)

var (
	ErrWorkloadSlotOccupied    = errors.New("the exact Kubernetes Deployment slot already exists")
	ErrWorkloadSlotUnconfirmed = fmt.Errorf("%w: Kubernetes Deployment slot CREATE unconfirmed", ErrUnavailable)
)

// WorkloadSlotCreatorConfig pins a slot in trusted installation configuration.
// Use a dedicated credential with GET on the pinned Namespace, ServiceAccount
// and Deployment and CREATE on deployments in the Namespace. RBAC grants
// CREATE across the resource. Fail-closed admission must reserve the name
// and selector, constrain the creator to the dormant object and both
// identity lifetimes, and protect the creation annotations on updates.
type WorkloadSlotCreatorConfig struct {
	Config
	ClusterID         string
	AccountID         string
	ApplicationID     string
	DeploymentName    string
	NamespaceUID      UID
	ServiceAccountUID UID
	DormantImage      string
}

// WorkloadSlotCreateIntent binds one CREATE to the digest of the exact
// authorized pending assignment. Keep the secret in the private controller
// journal. Only the derived marker and the AuditID reach Kubernetes.
type WorkloadSlotCreateIntent struct {
	AssignmentDigest string `json:"assignmentDigest"`
	AuditID          string `json:"auditId"`
	Secret           string `json:"secret"`
}

func NewWorkloadSlotCreateIntent(assignmentDigest string) (WorkloadSlotCreateIntent, error) {
	if !validWorkloadMarker(assignmentDigest, "sha256:") {
		return WorkloadSlotCreateIntent{}, ErrInvalidConfig
	}
	auditID, err := uuid.NewRandom()
	if err != nil {
		return WorkloadSlotCreateIntent{}, ErrUnavailable
	}
	var secret [sha256.Size]byte
	rand.Read(secret[:])
	return WorkloadSlotCreateIntent{AssignmentDigest: assignmentDigest, AuditID: auditID.String(),
		Secret: hex.EncodeToString(secret[:])}, nil
}

type WorkloadSlotCreator struct {
	scope        namespacedReader
	object       workloadfence.Object
	slot         WorkloadSlotIdentity
	path         string
	dormantImage string
}

func NewWorkloadSlotCreator(cfg WorkloadSlotCreatorConfig) (*WorkloadSlotCreator, error) {
	if cfg.Namespace != cfg.AccountID || !jwsv1.ValidID(cfg.AccountID) || !jwsv1.ValidApplicationID(cfg.ApplicationID) ||
		!dnsSubdomain(cfg.DeploymentName) || !jwsv1.ValidID(cfg.DeploymentName) || !jwsv1.ValidID(cfg.ClusterID) ||
		!jwsv1.ValidID(string(cfg.NamespaceUID)) || !jwsv1.ValidID(string(cfg.ServiceAccountUID)) {
		return nil, ErrInvalidConfig
	}
	if _, present := cfg.MatchLabels[podTemplateHashLabel]; present {
		return nil, ErrInvalidConfig
	}
	if _, err := spec.ParseImage(cfg.DormantImage); err != nil {
		return nil, ErrInvalidConfig
	}
	scope, err := newNamespacedReader(cfg.Config, cfg.NamespaceUID)
	if err != nil {
		return nil, err
	}
	return &WorkloadSlotCreator{
		scope: scope,
		object: workloadfence.Object{ClusterID: cfg.ClusterID, Namespace: cfg.AccountID,
			NamespaceUID: string(cfg.NamespaceUID), Name: cfg.DeploymentName},
		slot: WorkloadSlotIdentity{ServiceAccount: cfg.ApplicationID, ServiceAccountUID: string(cfg.ServiceAccountUID),
			SelectorLabels: scope.matchLabels},
		path: "/apis/apps/v1/namespaces/" + cfg.AccountID + "/deployments", dormantImage: cfg.DormantImage,
	}, nil
}

func (r *WorkloadSlotCreator) intentMarker(intent WorkloadSlotCreateIntent) (string, error) {
	if r == nil || r.scope.http == nil || !jwsv1.ValidJTI(intent.AuditID) ||
		!validWorkloadMarker(intent.AssignmentDigest, "sha256:") || !validWorkloadMarker(intent.Secret, "") {
		return "", ErrInvalidConfig
	}
	secret, err := hex.DecodeString(intent.Secret)
	if err != nil {
		return "", ErrInvalidConfig
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(strings.Join([]string{
		"iori/workload-slot-create/v1", intent.AssignmentDigest, intent.AuditID, r.slotBinding(),
	}, "\x00")))
	return "sha256:" + hex.EncodeToString(mac.Sum(nil)), nil
}

// EnrollmentBinding pins the native configuration to one environment's
// canonical Account namespace and Application ServiceAccount.
func (r *WorkloadSlotCreator) EnrollmentBinding(accountID, applicationID string) (workloadfence.Object, string, error) {
	if r == nil || r.scope.http == nil || r.object.Namespace != accountID || r.slot.ServiceAccount != applicationID {
		return workloadfence.Object{}, "", ErrInvalidConfig
	}
	return r.object, r.slotBinding(), nil
}

// MatchesProfileIdentity confirms that the slot uses exactly the provisioned
// Namespace and ServiceAccount lifetimes without requiring a Deployment UID.
func (r *WorkloadSlotCreator) MatchesProfileIdentity(identity ProfileIdentityQuery) bool {
	return r != nil && r.scope.http != nil && r.object.ClusterID == identity.ClusterID &&
		r.object.Namespace == identity.AccountID && r.slot.ServiceAccount == identity.ApplicationID &&
		r.scope.namespaceUID == identity.NamespaceUID && r.slot.ServiceAccountUID == string(identity.ServiceAccountUID)
}

func (r *WorkloadSlotCreator) slotBinding() string {
	selector, _ := equalitySelector(r.slot.SelectorLabels)
	material := strings.Join([]string{
		"iori/workload-slot-enrollment/v1", r.object.ClusterID, r.object.Namespace, r.object.NamespaceUID, r.object.Name,
		r.slot.ServiceAccount, r.slot.ServiceAccountUID, r.scope.origin.String(), selector, r.dormantImage,
	}, "\x00")
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(material)))
}

// WorkloadCreationReceipt carries the public creation marker and native
// identities from the controller's completed creation record.
type WorkloadCreationReceipt struct {
	Object            workloadfence.Object `json:"object"`
	ServiceAccountUID string               `json:"serviceAccountUid"`
	AuditID           string               `json:"auditId"`
	Marker            string               `json:"marker"`
}

// CreationReceipt projects the durable CREATE outcome without publishing the
// intent secret. The effect owner still confirms these facts in Kubernetes.
func (r *WorkloadSlotCreator) CreationReceipt(intent WorkloadSlotCreateIntent, object workloadfence.Object) (WorkloadCreationReceipt, error) {
	marker, err := r.intentMarker(intent)
	if err != nil {
		return WorkloadCreationReceipt{}, err
	}
	expected := r.object
	expected.UID = object.UID
	if object != expected || !jwsv1.ValidID(object.UID) {
		return WorkloadCreationReceipt{}, ErrInvalidConfig
	}
	return WorkloadCreationReceipt{Object: object, ServiceAccountUID: r.slot.ServiceAccountUID, AuditID: intent.AuditID, Marker: marker}, nil
}

// MatchesPreparation binds recovery to the original intent, exact native
// lifetimes and frozen dormant Deployment. It does not authorize dispatch.
func (r *WorkloadSlotCreator) MatchesPreparation(intent WorkloadSlotCreateIntent, prepared PreparedWorkloadCreate) bool {
	marker, err := r.intentMarker(intent)
	if err != nil || !prepared.Valid() || prepared.AuditID != intent.AuditID ||
		prepared.NamespaceUID != r.scope.namespaceUID || string(prepared.ServiceAccountUID) != r.slot.ServiceAccountUID ||
		prepared.Key != (PreparedWorkloadCreateKey{ClusterID: r.object.ClusterID, Kind: "Deployment",
			Namespace: r.object.Namespace, Name: r.object.Name, Marker: marker}) {
		return false
	}
	body, err := json.Marshal(r.dormantDeployment(marker))
	if err != nil {
		return false
	}
	digest, err := nativecreate.Digest(body)
	return err == nil && digest == prepared.ObjectDigest
}

// ConfirmVacant verifies both parent lifetimes and an exact NotFound for the
// enrolled Deployment. A subsequent CREATE still performs its own checks.
func (r *WorkloadSlotCreator) ConfirmVacant(ctx context.Context) error {
	if r == nil || r.scope.http == nil || ctx == nil {
		return ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.scope.timeout)
	defer cancel()
	credential, err := r.credentialForSlot(ctx)
	if err != nil {
		return err
	}
	endpoint := r.scope.origin
	endpoint.Path = r.path + "/" + r.object.Name
	raw, status, err := readKubernetesJSONResponse(ctx, r.scope.http, endpoint, credential, maxPageBytes, true)
	if err != nil {
		return err
	}
	if status == http.StatusOK {
		return ErrWorkloadSlotOccupied
	}
	if !r.exactNotFound(raw) {
		return ErrInvalidResponse
	}
	return nil
}

// Prepare checks the two identity lifetimes and the exact Deployment vacancy.
// authorize runs immediately before the one-shot POST. It must recheck the
// pending assignment and durably record that the attempt may be sent. Persist
// the returned UID before handing it to an effect owner.
func (r *WorkloadSlotCreator) Prepare(ctx context.Context, intent WorkloadSlotCreateIntent,
	authorize func(context.Context) error,
) (func(context.Context) (workloadfence.ObjectState, error), error) {
	if authorize == nil {
		return nil, ErrInvalidConfig
	}
	return r.prepare(ctx, intent, PreparedWorkloadCreateScope{}, func(ctx context.Context, _ PreparedWorkloadCreate) error {
		return authorize(ctx)
	})
}

// PrepareWithAdmission extends the same one-shot CREATE with a prepared native
// receipt. authorize must publish the receipt durably before returning.
func (r *WorkloadSlotCreator) PrepareWithAdmission(ctx context.Context, intent WorkloadSlotCreateIntent, target PreparedWorkloadCreateScope,
	authorize func(context.Context, PreparedWorkloadCreate) error,
) (func(context.Context) (workloadfence.ObjectState, error), error) {
	if authorize == nil || !target.valid() || r == nil || target.Address.AccountID != r.object.Namespace ||
		target.Address.ApplicationID != r.slot.ServiceAccount || target.Address.EnvironmentID != r.object.Name {
		return nil, ErrInvalidConfig
	}
	return r.prepare(ctx, intent, target, authorize)
}

func (r *WorkloadSlotCreator) prepare(ctx context.Context, intent WorkloadSlotCreateIntent, target PreparedWorkloadCreateScope,
	authorize func(context.Context, PreparedWorkloadCreate) error,
) (func(context.Context) (workloadfence.ObjectState, error), error) {
	marker, err := r.intentMarker(intent)
	if err != nil {
		return nil, err
	}
	if err := r.ConfirmVacant(ctx); err != nil {
		return nil, err
	}
	body, err := json.Marshal(r.dormantDeployment(marker))
	if err != nil {
		return nil, ErrInvalidConfig
	}
	var used atomic.Bool
	return func(ctx context.Context) (workloadfence.ObjectState, error) {
		if !used.CompareAndSwap(false, true) {
			return workloadfence.ObjectState{}, ErrWorkloadSlotUnconfirmed
		}
		return r.create(ctx, intent.AuditID, marker, body, target, authorize)
	}, nil
}

func (r *WorkloadSlotCreator) create(ctx context.Context, auditID, marker string, body []byte,
	target PreparedWorkloadCreateScope, authorize func(context.Context, PreparedWorkloadCreate) error,
) (workloadfence.ObjectState, error) {
	ctx, cancel := context.WithTimeout(ctx, r.scope.timeout)
	defer cancel()
	credential, err := r.credentialForSlot(ctx)
	if err != nil {
		return workloadfence.ObjectState{}, err
	}
	endpoint := r.scope.origin
	endpoint.Path = r.path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return workloadfence.ObjectState{}, ErrInvalidConfig
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Audit-ID", auditID)
	var prepared PreparedWorkloadCreate
	if target != (PreparedWorkloadCreateScope{}) {
		key := PreparedWorkloadCreateKey{ClusterID: r.object.ClusterID, Kind: "Deployment", Namespace: r.object.Namespace,
			Name: r.object.Name, Marker: marker}
		prepared, err = prepareWorkloadCreate(ctx, key, target, r.scope.namespaceUID, UID(r.slot.ServiceAccountUID), auditID, credential, body)
		if err != nil {
			return workloadfence.ObjectState{}, err
		}
		req.Header.Set("User-Agent", nativecreate.FieldManager)
	}
	if err := authorize(ctx, prepared); err != nil {
		return workloadfence.ObjectState{}, err
	}
	resp, err := r.scope.http.Do(req)
	if err != nil {
		return workloadfence.ObjectState{}, ErrWorkloadSlotUnconfirmed
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || !kubernetesJSONContent(resp) || resp.ContentLength > maxPageBytes {
		return workloadfence.ObjectState{}, ErrWorkloadSlotUnconfirmed
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
	if err != nil || len(raw) > maxPageBytes || ctx.Err() != nil {
		return workloadfence.ObjectState{}, ErrWorkloadSlotUnconfirmed
	}
	var metadata json.RawMessage
	var uid UID
	if !utf8.Valid(raw) || readObject(raw, map[string]any{"metadata": &metadata}) != nil ||
		readObject(metadata, map[string]any{"uid": &uid}) != nil || !jwsv1.ValidID(string(uid)) {
		return workloadfence.ObjectState{}, ErrWorkloadSlotUnconfirmed
	}
	if _, err := r.decodeCreated(raw, marker, uid); err != nil {
		return workloadfence.ObjectState{}, err
	}
	state, err := r.readCreated(ctx, marker, uid)
	if err != nil {
		return workloadfence.ObjectState{}, fmt.Errorf("%w: %w", ErrWorkloadSlotUnconfirmed, err)
	}
	return state, nil
}

func (r *WorkloadSlotCreator) credentialForSlot(ctx context.Context) (string, error) {
	credential, err := readCredential(ctx, r.scope.credentials)
	if err != nil {
		return "", err
	}
	if err := r.verifyIdentities(ctx, credential); err != nil {
		return "", err
	}
	return credential, nil
}

func (r *WorkloadSlotCreator) verifyIdentities(ctx context.Context, credential string) error {
	namespace, err := r.scope.readNamespace(ctx, credential)
	if err != nil {
		return err
	}
	if namespace.deletionTimestamp != nil {
		return ErrInvalidResponse
	}
	account, err := r.scope.readCoreIdentity(ctx, credential,
		r.scope.coreNamespacePath()+"/serviceaccounts/"+r.slot.ServiceAccount, "ServiceAccount")
	if err != nil {
		return err
	}
	if account.name != r.slot.ServiceAccount || account.namespace != r.object.Namespace ||
		account.uid != UID(r.slot.ServiceAccountUID) || account.deletionTimestamp != nil {
		return ErrInvalidResponse
	}
	return nil
}

func (r *WorkloadSlotCreator) exactNotFound(raw []byte) bool {
	var kind, version, status, reason, name, group, resource string
	var code int
	var details json.RawMessage
	return utf8.Valid(raw) && readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "status": &status, "reason": &reason, "code": &code, "details": &details,
	}) == nil && kind == "Status" && version == "v1" && status == "Failure" && reason == "NotFound" && code == http.StatusNotFound &&
		readObject(details, map[string]any{"name": &name, "group": &group, "kind": &resource}) == nil &&
		name == r.object.Name && group == "apps" && resource == "deployments"
}

// ReadCreated rechecks a dormant slot whose UID is fixed by the journal.
// After handing the UID to the effect owner, use WorkloadFence instead.
func (r *WorkloadSlotCreator) ReadCreated(ctx context.Context, intent WorkloadSlotCreateIntent, uid UID) (workloadfence.ObjectState, error) {
	marker, err := r.intentMarker(intent)
	if err != nil || !jwsv1.ValidID(string(uid)) {
		return workloadfence.ObjectState{}, ErrInvalidConfig
	}
	return r.readCreated(ctx, marker, uid)
}

// VerifyLifetime reads an already proven Deployment and its installed
// Namespace and ServiceAccount lifetimes after fencing can change the gate
// and template. It accepts solely the caller's durable UID.
func (r *WorkloadSlotCreator) VerifyLifetime(ctx context.Context, object workloadfence.Object) error {
	if r == nil || r.scope.http == nil || !jwsv1.ValidID(object.UID) {
		return ErrInvalidConfig
	}
	pin := r.object
	pin.UID = object.UID
	if object != pin {
		return ErrInvalidConfig
	}
	fence := WorkloadFence{scope: r.scope, object: pin, slot: &r.slot, path: r.path + "/" + pin.Name}
	live, err := fence.read(ctx)
	if err != nil {
		return err
	}
	if !r.slot.matchesTemplate(live.template, false) {
		return ErrWorkloadSlotUnconfirmed
	}
	return nil
}

func (r *WorkloadSlotCreator) readCreated(ctx context.Context, marker string, uid UID) (workloadfence.ObjectState, error) {
	ctx, cancel := context.WithTimeout(ctx, r.scope.timeout)
	defer cancel()
	credential, err := r.credentialForSlot(ctx)
	if err != nil {
		return workloadfence.ObjectState{}, err
	}
	raw, err := r.scope.readJSON(ctx, credential, r.path+"/"+r.object.Name)
	if err != nil {
		return workloadfence.ObjectState{}, err
	}
	state, err := r.decodeCreated(raw, marker, uid)
	if err != nil {
		return workloadfence.ObjectState{}, err
	}
	if err := r.verifyIdentities(ctx, credential); err != nil {
		return workloadfence.ObjectState{}, err
	}
	if ctx.Err() != nil {
		return workloadfence.ObjectState{}, unavailable(ctx)
	}
	return state, nil
}

func (r *WorkloadSlotCreator) decodeCreated(raw []byte, marker string, uid UID) (workloadfence.ObjectState, error) {
	fence := WorkloadFence{scope: r.scope, object: r.object, slot: &r.slot}
	fence.object.UID = string(uid)
	deployment, err := fence.decodeDeployment(raw)
	if err != nil || deployment.replicas != 0 || deployment.state.Gate != "bootstrap" || deployment.state.Command != "none" ||
		!r.matchesDormant(raw, deployment.template, marker) {
		return workloadfence.ObjectState{}, ErrWorkloadSlotUnconfirmed
	}
	return deployment.state, nil
}

type dormantDeployment struct {
	APIVersion string          `json:"apiVersion"`
	Kind       string          `json:"kind"`
	Metadata   dormantMetadata `json:"metadata"`
	Spec       struct {
		Replicas int `json:"replicas"`
		Selector struct {
			MatchLabels map[string]string `json:"matchLabels"`
		} `json:"selector"`
		Template struct {
			Metadata dormantMetadata `json:"metadata"`
			Spec     dormantPodSpec  `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

type dormantMetadata struct {
	Name        string            `json:"name,omitempty"`
	Namespace   string            `json:"namespace,omitempty"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type dormantPodSpec struct {
	ServiceAccountName           string             `json:"serviceAccountName"`
	AutomountServiceAccountToken bool               `json:"automountServiceAccountToken"`
	EnableServiceLinks           bool               `json:"enableServiceLinks"`
	Containers                   []dormantContainer `json:"containers"`
}

type dormantContainer struct {
	Name    string   `json:"name"`
	Image   string   `json:"image"`
	Command []string `json:"command"`
}

func (r *WorkloadSlotCreator) dormantDeployment(marker string) dormantDeployment {
	input := dormantDeployment{APIVersion: "apps/v1", Kind: "Deployment", Metadata: dormantMetadata{
		Name: r.object.Name, Namespace: r.object.Namespace, Labels: r.scope.matchLabels,
		Annotations: map[string]string{
			WorkloadGateAnnotation: "bootstrap", WorkloadCommandAnnotation: "none",
			WorkloadSlotIntentAnnotation: marker, WorkloadSlotNamespaceUIDAnnotation: r.object.NamespaceUID,
			WorkloadSlotServiceAccountUIDAnnotation: r.slot.ServiceAccountUID,
		},
	}}
	input.Spec.Selector.MatchLabels = r.slot.SelectorLabels
	input.Spec.Template.Metadata.Labels = r.slot.SelectorLabels
	input.Spec.Template.Spec = dormantPodSpec{ServiceAccountName: r.slot.ServiceAccount,
		Containers: []dormantContainer{{Name: "dormant", Image: r.dormantImage, Command: []string{"/bin/false"}}}}
	return input
}

func (r *WorkloadSlotCreator) matchesDormant(raw, template json.RawMessage, marker string) bool {
	var metadata, deploymentSpec, podSpec, podMetadata json.RawMessage
	var annotations, labels podLabels
	var paused bool
	if readObject(raw, map[string]any{"metadata": &metadata, "spec": &deploymentSpec}) != nil ||
		readObject(metadata, map[string]any{"annotations": &annotations}) != nil ||
		annotations[WorkloadSlotIntentAnnotation] != marker ||
		annotations[WorkloadSlotNamespaceUIDAnnotation] != r.object.NamespaceUID ||
		annotations[WorkloadSlotServiceAccountUIDAnnotation] != r.slot.ServiceAccountUID ||
		readObject(deploymentSpec, map[string]any{"paused": &paused}) != nil || paused ||
		!r.slot.matchesTemplate(template, false) ||
		readObject(template, map[string]any{"spec": &podSpec, "metadata": &podMetadata}) != nil ||
		readObject(podMetadata, map[string]any{"labels": &labels}) != nil || !maps.Equal(labels, r.slot.SelectorLabels) {
		return false
	}
	var automount, links *bool
	var containers, initContainers, ephemeralContainers []json.RawMessage
	if readObject(podSpec, map[string]any{
		"automountServiceAccountToken": &automount, "enableServiceLinks": &links, "containers": &containers,
		"initContainers": &initContainers, "ephemeralContainers": &ephemeralContainers,
	}) != nil || automount == nil || *automount || links == nil || *links ||
		len(containers) != 1 || len(initContainers) != 0 || len(ephemeralContainers) != 0 {
		return false
	}
	var name, image string
	var command []string
	return readObject(containers[0], map[string]any{"name": &name, "image": &image, "command": &command}) == nil &&
		name == "dormant" && image == r.dormantImage && slices.Equal(command, []string{"/bin/false"})
}
