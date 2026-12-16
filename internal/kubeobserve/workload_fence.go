// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/gowebpki/jcs"
	"golang.org/x/sync/errgroup"
)

const (
	WorkloadGateAnnotation    = "iori.pro-robotech.io/workload-gate"
	WorkloadCommandAnnotation = "iori.pro-robotech.io/workload-command"
	// WorkloadUpdateFieldManager is the default Kubernetes field manager for
	// the workload PATCH, derived from net/http's User-Agent.
	WorkloadUpdateFieldManager = "Go-http-client"

	workloadGatePath    = "/metadata/annotations/iori.pro-robotech.io~1workload-gate"
	workloadCommandPath = "/metadata/annotations/iori.pro-robotech.io~1workload-command"
)

// BeginWorkloadUpdate registers the exact in-flight PATCH and the authenticated
// principal expected from its projected credential. The callback receives no
// bearer and must return a release function for every successful registration.
type BeginWorkloadUpdate func(context.Context, workloadfence.Patch, PreparedWorkloadCreateActor) (release func(), err error)

// WorkloadFenceConfig pins the write credential to the scope of one existing
// apps/v1 Deployment. RBAC grants GET on the named Namespace and GET and PATCH
// on the named Deployment. An installed slot also requires GET on its exact
// ServiceAccount.
type WorkloadFenceConfig struct {
	Config
	Object       workloadfence.Object
	SlotIdentity *WorkloadSlotIdentity
	// CreationMarker is the proof published after the exact initial CREATE.
	CreationMarker string
	BeginUpdate    BeginWorkloadUpdate
}

// WorkloadSlotIdentity pins the provisioned ServiceAccount lifetime and the
// exact Deployment selector of one installed workload slot.
type WorkloadSlotIdentity struct {
	ServiceAccount    string
	ServiceAccountUID string
	SelectorLabels    map[string]string
}

type WorkloadFence struct {
	scope          namespacedReader
	object         workloadfence.Object
	path           string
	slot           *WorkloadSlotIdentity
	creationMarker string
	beginUpdate    BeginWorkloadUpdate
}

type ownedDeployment struct {
	state       workloadfence.ObjectState
	replicas    int32
	template    json.RawMessage
	annotations podLabels
	raw         []byte
}

var _ workloadfence.Backend = (*WorkloadFence)(nil)
var _ workloadfence.DeactivationReader = (*WorkloadFence)(nil)
var _ workloadfence.ApplicationImageReader = (*WorkloadFence)(nil)

func NewWorkloadFence(cfg WorkloadFenceConfig) (*WorkloadFence, error) {
	object := cfg.Object
	if cfg.Namespace != object.Namespace || !dnsSubdomain(object.Name) || !visibleASCII(object.ClusterID, 512) ||
		!visibleASCII(object.UID, 512) ||
		(cfg.CreationMarker != "" && (cfg.SlotIdentity == nil || !validWorkloadMarker(cfg.CreationMarker, "sha256:"))) {
		return nil, ErrInvalidConfig
	}
	var slot *WorkloadSlotIdentity
	if cfg.SlotIdentity != nil {
		installed := *cfg.SlotIdentity
		if _, valid := equalitySelector(installed.SelectorLabels); !valid ||
			!dnsSubdomain(installed.ServiceAccount) || !visibleASCII(installed.ServiceAccountUID, 512) {
			return nil, ErrInvalidConfig
		}
		installed.SelectorLabels = maps.Clone(installed.SelectorLabels)
		slot = &installed
	}
	scope, err := newNamespacedReader(cfg.Config, UID(object.NamespaceUID))
	if err != nil {
		return nil, err
	}
	path := "/apis/apps/v1/namespaces/" + object.Namespace + "/deployments/" + object.Name
	return &WorkloadFence{scope: scope, object: object, path: path, slot: slot,
		creationMarker: cfg.CreationMarker, beginUpdate: cfg.BeginUpdate}, nil
}

// Read obtains the current owner markers on the exact Deployment using Most
// Recent reads of the namespace and installed ServiceAccount before and after it.
func (r *WorkloadFence) Read(ctx context.Context) (workloadfence.ObjectState, error) {
	deployment, err := r.read(ctx)
	return deployment.state, err
}

// ReadApplicationImage confirms the immutable application manifest on the
// same native Kubernetes read as the owner markers.
func (r *WorkloadFence) ReadApplicationImage(ctx context.Context) (workloadfence.ObjectState, string, error) {
	deployment, err := r.read(ctx)
	if err != nil {
		return workloadfence.ObjectState{}, "", err
	}
	image, err := (workloadfence.WorkloadChange{Template: deployment.template}).NativeApplicationImage()
	if err != nil {
		return workloadfence.ObjectState{}, "", workloadFenceUnavailable(ErrInvalidResponse)
	}
	return deployment.state, image, nil
}

// ReadDeactivation records the exact protected template and desired replicas
// from the same native Kubernetes read as the command marker.
func (r *WorkloadFence) ReadDeactivation(ctx context.Context) (workloadfence.DeactivationState, error) {
	if r == nil || r.slot == nil {
		return workloadfence.DeactivationState{}, ErrInvalidConfig
	}
	deployment, err := r.read(ctx)
	if err != nil {
		return workloadfence.DeactivationState{}, err
	}
	digest, err := deployment.templateDigest()
	if err != nil {
		return workloadfence.DeactivationState{}, err
	}
	return workloadfence.DeactivationState{ObjectState: deployment.state, Replicas: deployment.replicas, TemplateDigest: digest}, nil
}

func (r *WorkloadFence) read(ctx context.Context) (ownedDeployment, error) {
	if r == nil || r.scope.http == nil {
		return ownedDeployment{}, ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.scope.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.scope.credentials)
	if err != nil {
		return ownedDeployment{}, workloadFenceUnavailable(err)
	}
	return r.readOwnedDeployment(ctx, credential)
}

// ReadRetirement checks that the Deployment controller observed the current
// zero-scale generation. The caller must verify native Pod and ReplicaSet
// drain separately. Only the identity and owner markers are pinned by expected;
// Kubernetes status updates may advance the object's resource version.
func (r *WorkloadFence) ReadRetirement(ctx context.Context, expected workloadfence.ObjectState) (workloadfence.ObjectState, error) {
	if r == nil || r.scope.http == nil || r.slot == nil {
		return workloadfence.ObjectState{}, ErrInvalidConfig
	}
	if expected.Object != r.object || !validWorkloadGate(expected.Gate) ||
		expected.Command == "none" || !validWorkloadCommand(expected.Command) {
		return workloadfence.ObjectState{}, workloadfence.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, r.scope.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.scope.credentials)
	if err != nil {
		return workloadfence.ObjectState{}, workloadFenceUnavailable(err)
	}
	deployment, err := r.readOwnedDeployment(ctx, credential)
	if err != nil {
		return workloadfence.ObjectState{}, err
	}
	if deployment.state.Gate != expected.Gate || deployment.state.Command != expected.Command {
		return workloadfence.ObjectState{}, workloadfence.ErrStale
	}
	if deployment.replicas != 0 || !deploymentObservedAtZero(deployment.raw) {
		return workloadfence.ObjectState{}, workloadFenceUnavailable(ErrInvalidResponse)
	}
	return deployment.state, nil
}

// Apply sends one immutable CAS against the reserved resourceVersion. The
// caller resolves the admitted command from authoritative Read and its journal.
func (r *WorkloadFence) Apply(ctx context.Context, plan workloadfence.Patch) (err error) {
	started, stage := time.Now(), "validate"
	defer func() {
		if err != nil {
			slog.WarnContext(ctx, "deployment write failed", "stage", stage, "workload", plan.Workload != nil,
				"elapsed_ms", time.Since(started).Milliseconds(), "deadline", ctx.Err() == context.DeadlineExceeded)
		}
	}()
	if r == nil || r.scope.http == nil {
		return ErrInvalidConfig
	}
	if plan.Before.Object != r.object {
		return workloadfence.ErrInvalid
	}
	if plan.Workload != nil {
		scaleOnly := plan.Workload.Retire || plan.Workload.Deactivate
		if (scaleOnly && r.slot == nil) || (!scaleOnly && r.slot != nil && !r.slot.matchesTemplate(plan.Workload.Template, false)) {
			return workloadfence.ErrInvalid
		}
	}
	body, err := encodeWorkloadFencePatch(plan)
	if err != nil {
		return err
	}

	stage = "credential"
	ctx, cancel := context.WithTimeout(ctx, r.scope.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.scope.credentials)
	if err != nil {
		return workloadFenceUnavailable(err)
	}
	stage = "preconditions"
	current, err := r.readOwnedDeployment(ctx, credential)
	if err != nil {
		return err
	}
	if current.state.ResourceVersion != plan.Before.ResourceVersion {
		return workloadfence.ErrStale
	}
	if current.state != plan.Before {
		return workloadFenceUnavailable(ErrInvalidResponse)
	}
	if plan.BeforeTemplateDigest != "" && !current.matchesTemplateDigest(plan.BeforeTemplateDigest) {
		return workloadFenceUnavailable(ErrInvalidResponse)
	}
	stage = "patch"
	raw, err := r.patch(ctx, credential, body, plan)
	if err != nil {
		return err
	}

	stage = "response"
	applied, err := r.decodeDeployment(raw)
	if err != nil {
		return err
	}
	if applied.state.ResourceVersion == plan.Before.ResourceVersion || applied.state.Gate != plan.Gate ||
		applied.state.Command != plan.Command || (plan.Workload != nil && applied.replicas != plan.Workload.Replicas) ||
		(plan.BeforeTemplateDigest != "" && !applied.matchesTemplateDigest(plan.BeforeTemplateDigest)) {
		return workloadFenceUnavailable(ErrInvalidResponse)
	}
	if err := r.verifyServiceAccount(ctx, credential); err != nil {
		return err
	}
	return r.verifyNamespace(ctx, credential)
}

func (r *WorkloadFence) readOwnedDeployment(ctx context.Context, credential string) (ownedDeployment, error) {
	if err := r.verifyOpeningIdentity(ctx, credential); err != nil {
		return ownedDeployment{}, err
	}
	raw, err := r.scope.readJSON(ctx, credential, r.path)
	if err != nil {
		return ownedDeployment{}, workloadFenceUnavailable(err)
	}
	deployment, err := r.decodeDeployment(raw)
	if err != nil {
		return ownedDeployment{}, err
	}
	if err := r.verifyServiceAccount(ctx, credential); err != nil {
		return ownedDeployment{}, err
	}
	if err := r.verifyNamespace(ctx, credential); err != nil {
		return ownedDeployment{}, err
	}
	return deployment, nil
}

func (r *WorkloadFence) verifyOpeningIdentity(ctx context.Context, credential string) error {
	if r.slot == nil {
		return r.verifyNamespace(ctx, credential)
	}
	// Both paths and expected UIDs are fixed by the installation. Complete
	// both fresh reads before reading the Deployment with this credential.
	checks, reading := errgroup.WithContext(ctx)
	checks.Go(func() error { return r.verifyNamespace(reading, credential) })
	checks.Go(func() error { return r.verifyServiceAccount(reading, credential) })
	return checks.Wait()
}

func (r *WorkloadFence) verifyNamespace(ctx context.Context, credential string) error {
	namespace, err := r.scope.readNamespace(ctx, credential)
	if err != nil {
		return workloadFenceUnavailable(err)
	}
	if namespace.deletionTimestamp != nil {
		return workloadFenceUnavailable(ErrInvalidResponse)
	}
	return nil
}

func (r *WorkloadFence) verifyServiceAccount(ctx context.Context, credential string) error {
	if r.slot == nil {
		return nil
	}
	path := r.scope.coreNamespacePath() + "/serviceaccounts/" + r.slot.ServiceAccount
	account, err := r.scope.readCoreIdentity(ctx, credential, path, "ServiceAccount")
	if err != nil {
		return workloadFenceUnavailable(err)
	}
	if account.name != r.slot.ServiceAccount || account.namespace != r.object.Namespace ||
		account.uid != UID(r.slot.ServiceAccountUID) || account.deletionTimestamp != nil {
		return workloadFenceUnavailable(ErrInvalidResponse)
	}
	return nil
}

func (r *WorkloadFence) decodeDeployment(raw []byte) (ownedDeployment, error) {
	deployment, err := decodeOwnedDeployment(raw, r.object, r.scope.matchLabels, r.slot)
	if err != nil {
		return ownedDeployment{}, err
	}
	annotations := deployment.annotations
	if r.creationMarker != "" && (annotations[WorkloadSlotIntentAnnotation] != r.creationMarker ||
		annotations[WorkloadSlotNamespaceUIDAnnotation] != r.object.NamespaceUID ||
		annotations[WorkloadSlotServiceAccountUIDAnnotation] != r.slot.ServiceAccountUID) {
		return ownedDeployment{}, workloadFenceUnavailable(ErrInvalidResponse)
	}
	if r.slot != nil && !r.slot.matchesTemplate(deployment.template, deployment.replicas == 0 && deployment.state.Command == "none") {
		return ownedDeployment{}, workloadFenceUnavailable(ErrInvalidResponse)
	}
	return deployment, nil
}

func decodeOwnedDeployment(raw []byte, object workloadfence.Object, wantLabels map[string]string, slot *WorkloadSlotIdentity) (ownedDeployment, error) {
	var kind, version, name, namespace, uid string
	var metadata, spec, selector, template json.RawMessage
	var labels, annotations podLabels
	var deletionTimestamp *time.Time
	var resourceVersion ResourceVersion
	var replicas *int32
	state := workloadfence.ObjectState{Object: object}
	specFields := map[string]any{"replicas": &replicas}
	if slot != nil {
		specFields["selector"] = &selector
		specFields["template"] = &template
	}

	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "metadata": &metadata, "spec": &spec,
	}) != nil || kind != "Deployment" || version != "apps/v1" ||
		readObject(metadata, map[string]any{
			"name": &name, "namespace": &namespace, "uid": &uid, "resourceVersion": &resourceVersion,
			"deletionTimestamp": &deletionTimestamp, "annotations": &annotations, "labels": &labels,
		}) != nil || name != object.Name || namespace != object.Namespace || uid != object.UID ||
		deletionTimestamp != nil || !matchesLabels(labels, wantLabels) || !validVersion(resourceVersion) ||
		readObject(spec, specFields) != nil || replicas == nil || *replicas < 0 {
		return ownedDeployment{}, workloadFenceUnavailable(ErrInvalidResponse)
	}
	state.ResourceVersion = string(resourceVersion)
	state.Gate = annotations[WorkloadGateAnnotation]
	state.Command = annotations[WorkloadCommandAnnotation]
	if !validWorkloadGate(state.Gate) || !validWorkloadCommand(state.Command) {
		return ownedDeployment{}, workloadFenceUnavailable(ErrInvalidResponse)
	}
	if slot != nil && !slot.matchesSelector(selector) {
		return ownedDeployment{}, workloadFenceUnavailable(ErrInvalidResponse)
	}
	return ownedDeployment{state: state, replicas: *replicas, template: template, annotations: annotations, raw: raw}, nil
}

func (d ownedDeployment) templateDigest() (string, error) {
	if !validWorkloadFenceTemplate(d.template) {
		return "", workloadFenceUnavailable(ErrInvalidResponse)
	}
	// Retain Kubernetes integer tokens exactly while normalizing object keys.
	decoder := json.NewDecoder(bytes.NewReader(d.template))
	decoder.UseNumber()
	var template map[string]any
	if err := decoder.Decode(&template); err != nil {
		return "", workloadFenceUnavailable(ErrInvalidResponse)
	}
	encoded, err := json.Marshal(template)
	if err != nil {
		return "", workloadFenceUnavailable(ErrInvalidResponse)
	}
	digest := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func (d ownedDeployment) matchesTemplateDigest(expected string) bool {
	digest, err := d.templateDigest()
	return err == nil && digest == expected
}

func deploymentObservedAtZero(raw []byte) bool {
	var metadata, status json.RawMessage
	var generation, observedGeneration int64
	var replicas, updated, ready, available, unavailable, terminating int32
	return readObject(raw, map[string]any{"metadata": &metadata, "status": &status}) == nil &&
		readObject(metadata, map[string]any{"generation": &generation}) == nil && generation > 0 &&
		readObject(status, map[string]any{
			"observedGeneration": &observedGeneration, "replicas": &replicas, "updatedReplicas": &updated,
			"readyReplicas": &ready, "availableReplicas": &available, "unavailableReplicas": &unavailable,
			"terminatingReplicas": &terminating,
		}) == nil && observedGeneration == generation && replicas == 0 && updated == 0 && ready == 0 &&
		available == 0 && unavailable == 0 && terminating == 0
}

func (s *WorkloadSlotIdentity) matchesSelector(raw json.RawMessage) bool {
	var labels podLabels
	var expressions []json.RawMessage
	return readObject(raw, map[string]any{"matchLabels": &labels, "matchExpressions": &expressions}) == nil &&
		len(expressions) == 0 && maps.Equal(labels, s.SelectorLabels)
}

func (s *WorkloadSlotIdentity) matchesTemplate(raw json.RawMessage, dormant bool) bool {
	if len(raw) > maxPageBytes || !utf8.Valid(raw) {
		return false
	}
	var metadata, spec json.RawMessage
	var labels podLabels
	var account, legacyAccount string
	if readObject(raw, map[string]any{"metadata": &metadata, "spec": &spec}) != nil ||
		readObject(metadata, map[string]any{"labels": &labels}) != nil || !matchesLabels(labels, s.SelectorLabels) ||
		readObject(spec, map[string]any{"serviceAccountName": &account, "serviceAccount": &legacyAccount}) != nil ||
		(legacyAccount != "" && legacyAccount != account) {
		return false
	}
	// A pre-created zero-replica slot can still hold its bootstrap template.
	return account == s.ServiceAccount || (dormant && (account == "" || account == "default"))
}

type deploymentPatchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

func encodeWorkloadFencePatch(plan workloadfence.Patch) ([]byte, error) {
	before := plan.Before
	if !validVersion(ResourceVersion(before.ResourceVersion)) || !validWorkloadGate(before.Gate) ||
		!validWorkloadCommand(before.Command) || !validWorkloadGate(plan.Gate) || !validWorkloadCommand(plan.Command) {
		return nil, workloadfence.ErrInvalid
	}
	deactivate := plan.Workload != nil && plan.Workload.Deactivate
	retire := plan.Workload != nil && plan.Workload.Retire
	if (deactivate || plan.BeforeTemplateDigest != "") &&
		(!(deactivate || retire) || !validWorkloadMarker(plan.BeforeTemplateDigest, "sha256:")) {
		return nil, workloadfence.ErrInvalid
	}
	operations := []deploymentPatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: before.Object.UID},
		{Op: "test", Path: "/metadata/resourceVersion", Value: before.ResourceVersion},
		{Op: "test", Path: workloadGatePath, Value: before.Gate},
		{Op: "test", Path: workloadCommandPath, Value: before.Command},
	}
	if plan.Workload == nil {
		if before.Gate == plan.Gate || plan.Gate == "bootstrap" || before.Command != plan.Command {
			return nil, workloadfence.ErrInvalid
		}
		operations = append(operations, deploymentPatchOperation{Op: "replace", Path: workloadGatePath, Value: plan.Gate})
	} else {
		if before.Gate != plan.Gate || !strings.HasPrefix(plan.Gate, "open-") || before.Command == plan.Command ||
			plan.Command == "none" || plan.Workload.Replicas < 0 {
			return nil, workloadfence.ErrInvalid
		}
		operations = append(operations, deploymentPatchOperation{Op: "replace", Path: "/spec/replicas", Value: plan.Workload.Replicas})
		if plan.Workload.Retire || deactivate {
			if (plan.Workload.Retire && deactivate) || before.Command == "none" || plan.Workload.Replicas != 0 || len(plan.Workload.Template) != 0 {
				return nil, workloadfence.ErrInvalid
			}
		} else {
			if !validWorkloadFenceTemplate(plan.Workload.Template) {
				return nil, workloadfence.ErrInvalid
			}
			operations = append(operations, deploymentPatchOperation{Op: "replace", Path: "/spec/template", Value: plan.Workload.Template})
		}
		operations = append(operations, deploymentPatchOperation{Op: "replace", Path: workloadCommandPath, Value: plan.Command})
	}
	body, err := json.Marshal(operations)
	if err != nil || len(body) > maxPageBytes {
		return nil, workloadfence.ErrInvalid
	}
	return body, nil
}

func validWorkloadGate(gate string) bool {
	return gate == "bootstrap" || validWorkloadMarker(gate, "open-") || validWorkloadMarker(gate, "closed-")
}

func validWorkloadCommand(command string) bool {
	return command == "none" || validWorkloadMarker(command, "cmd-")
}

func validWorkloadMarker(marker, prefix string) bool {
	hex, ok := strings.CutPrefix(marker, prefix)
	if !ok || len(hex) != 64 {
		return false
	}
	for _, c := range hex {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validWorkloadFenceTemplate(template json.RawMessage) bool {
	if len(template) > maxPageBytes || !utf8.Valid(template) {
		return false
	}
	var haveSpec bool
	if readMembers(template, func(key string, value json.RawMessage) error {
		if (key != "metadata" && key != "spec") || len(value) == 0 || value[0] != '{' {
			return ErrInvalidResponse
		}
		if key == "spec" {
			haveSpec = true
		}
		return nil
	}) != nil || !haveSpec {
		return false
	}
	// Check duplicate members inside the template while retaining the original
	// numeric tokens when sending the request to Kubernetes.
	_, err := jcs.Transform(template)
	return err == nil
}

func (r *WorkloadFence) patch(ctx context.Context, credential string, body []byte, plan workloadfence.Patch) ([]byte, error) {
	endpoint := r.scope.origin
	endpoint.Path = r.path
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, workloadFenceUnavailable(ErrInvalidConfig)
	}
	// Prevent replay after a connection failure, even when the transport thinks
	// a request on a reused connection was unwritten.
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Content-Type", "application/json-patch+json")

	if r.beginUpdate != nil {
		actor, err := preparedWorkloadCreateActor(credential)
		if err != nil {
			return nil, workloadFenceUnavailable(ErrInvalidConfig)
		}
		if plan.Workload != nil {
			change := *plan.Workload
			change.Template = bytes.Clone(change.Template)
			plan.Workload = &change
		}
		release, err := r.beginUpdate(ctx, plan, actor)
		if release != nil {
			defer release()
		}
		if err != nil || release == nil || ctx.Err() != nil {
			return nil, workloadFenceUnavailable(ErrUnavailable)
		}
	}
	resp, err := r.scope.http.Do(req)
	if err != nil {
		return nil, workloadFenceUnavailable(unavailable(ctx))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		slog.WarnContext(ctx, "deployment patch rejected", "status", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusConflict &&
		resp.StatusCode != http.StatusUnprocessableEntity {
		return nil, workloadFenceUnavailable(ErrUnavailable)
	}
	mediaType, parameters, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	charset, hasCharset := parameters["charset"]
	if err != nil || mediaType != "application/json" || (hasCharset && !strings.EqualFold(charset, "utf-8")) ||
		len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 {
		return nil, workloadFenceUnavailable(ErrInvalidResponse)
	}
	if resp.ContentLength > maxPageBytes {
		return nil, workloadFenceUnavailable(ErrLimit)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
	if err != nil || ctx.Err() != nil {
		return nil, workloadFenceUnavailable(unavailable(ctx))
	}
	if len(raw) > maxPageBytes {
		return nil, workloadFenceUnavailable(ErrLimit)
	}
	if resp.StatusCode == http.StatusOK {
		return raw, nil
	}
	if workloadFenceRejected(resp.StatusCode, raw) {
		return nil, workloadfence.ErrStale
	}
	return nil, workloadFenceUnavailable(ErrInvalidResponse)
}

func workloadFenceRejected(code int, raw []byte) bool {
	var kind, version, status, reason string
	var statusCode int
	return utf8.Valid(raw) && readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "status": &status, "reason": &reason, "code": &statusCode,
	}) == nil && kind == "Status" && version == "v1" && status == "Failure" && statusCode == code &&
		((code == http.StatusConflict && reason == "Conflict") ||
			(code == http.StatusUnprocessableEntity && reason == "Invalid"))
}

func workloadFenceUnavailable(err error) error {
	return fmt.Errorf("%w: %w", workloadfence.ErrUnavailable, err)
}
