// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const (
	qualificationActivationAnnotation = "iori.pro-robotech.io/qualification-activation"
	qualificationActivationPointer    = "/metadata/annotations/iori.pro-robotech.io~1qualification-activation"
	managedQualificationWriter        = "system:serviceaccount:prt-iori:iori-controller"
	managedQualificationCNPGVersion   = "postgresql.cnpg.io/v1"
)

var qualificationActivationDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

// ActivateManagedCNPGQualification installs the single qualifier subject in
// the Helm-owned, initially empty RoleBinding. The existing writer uses its
// own identity only to issue the deliberately rejected native dry-run probe.
// Activation writes one exact RoleBinding and accepts lost replies only after
// the resulting native state has been read back.
func (r *CNPGQualificationProfileReader) ActivateManagedCNPGQualification(ctx context.Context, writerCredentials func(context.Context) (string, error),
	webhook string, endpoint dbordereffect.CNPGWriterGuardWebhookEndpoint,
) error {
	if r == nil || !r.config.Managed || ctx == nil || writerCredentials == nil {
		return dborderowner.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	readToken, err := r.config.Credentials(ctx)
	if err != nil || !validQualificationToken(readToken) {
		return dborderowner.ErrUnavailable
	}
	writerToken, err := writerCredentials(ctx)
	if err != nil || !validQualificationToken(writerToken) {
		return dborderowner.ErrDenied
	}
	initial, err := r.readManagedQualificationActivation(ctx, readToken, webhook, endpoint)
	if err != nil {
		return err
	}
	if err := r.verifyManagedQualificationWriter(ctx, writerToken, initial.writerUID); err != nil {
		return err
	}
	if initial.active {
		return nil
	}
	if err := r.probeManagedQualificationGuard(ctx, writerToken); err != nil {
		return err
	}
	if err := r.probeManagedQualificationAccess(ctx, writerToken, initial.binding); err != nil {
		return err
	}
	confirmed, err := r.readManagedQualificationActivation(ctx, readToken, webhook, endpoint)
	if err != nil {
		return err
	}
	if initial.stamp != confirmed.stamp || initial.revisions != confirmed.revisions || initial.binding.UID != confirmed.binding.UID {
		return dborderowner.ErrUnavailable
	}
	if confirmed.active {
		return nil
	}
	if confirmed.binding.ResourceVersion != initial.binding.ResourceVersion || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	return r.publishManagedQualificationAccess(ctx, writerToken, readToken, webhook, endpoint, confirmed)
}

type managedQualificationActivation struct {
	binding   qualificationMetadata
	writerUID string
	stamp     string
	revisions string
	active    bool
}

func (r *CNPGQualificationProfileReader) readManagedQualificationActivation(ctx context.Context, token, webhook string,
	endpoint dbordereffect.CNPGWriterGuardWebhookEndpoint,
) (managedQualificationActivation, error) {
	var state managedQualificationActivation
	cfg := r.config
	actor, _ := qualificationServiceAccount(cfg.Namespace.Namespace, cfg.Actor)
	ns, guard := cfg.Namespace.Namespace, cfg.GuardName
	resources := []qualificationResource{
		{"v1", "Namespace", "namespaces", "", ns, cfg.Namespace.NamespaceUID},
		{"v1", "ServiceAccount", "serviceaccounts", ns, actor, cfg.Actor.UID},
		{"v1", "ServiceAccount", "serviceaccounts", "prt-iori", "iori-controller", ""},
		{"v1", "ConfigMap", "configmaps", ns, cfg.ProfileConfigMap, cfg.ProfileConfigMapUID},
		{qualificationAdmission, "ValidatingAdmissionPolicy", "validatingadmissionpolicies", "", guard, ""},
		{qualificationAdmission, "ValidatingAdmissionPolicyBinding", "validatingadmissionpolicybindings", "", guard, ""},
		{qualificationRBAC, "Role", "roles", ns, guard, ""},
		{qualificationAdmission, "ValidatingWebhookConfiguration", "validatingwebhookconfigurations", "", cfg.LiveWebhookConfig, ""},
		{"apps/v1", "Deployment", "deployments", cfg.OperatorNamespace, cfg.OperatorDeployment, ""},
	}
	var operatorImage string
	stamp, revisions := sha256.New(), sha256.New()
	_, _ = io.WriteString(stamp, "iori/cnpg/qualification-activation/v1\x00")
	for _, resource := range resources {
		observed, err := r.read(ctx, token, resource)
		if err != nil {
			return state, err
		}
		switch resource.kind {
		case "Namespace":
			if !activeQualificationNamespace(observed) || observed.Metadata.Labels["kubernetes.io/metadata.name"] != ns {
				return state, dborderowner.ErrDenied
			}
		case "ServiceAccount":
			if resource.namespace == ns {
				if !qualificationHelmObject(observed, "cnpg", ns) || !shortLivedQualificationAccount(observed) {
					return state, dborderowner.ErrDenied
				}
			} else {
				if !qualificationHelmObject(observed, "iori", "prt-iori") || observed.Metadata.UID == cfg.Actor.UID || observed.Metadata.UID == cfg.Namespace.NamespaceUID {
					return state, dborderowner.ErrDenied
				}
				state.writerUID = observed.Metadata.UID
			}
		case "ConfigMap":
			profile, installation, err := qualificationProfile(observed)
			if err != nil || !installation || !qualificationHelmObject(observed, "cnpg", ns) ||
				!dbordereffect.ValidCNPGInstallationPlanSettings(profile) {
				return state, dborderowner.ErrDenied
			}
			operatorImage = profile.OperatorImage
		case "ValidatingAdmissionPolicy":
			if !activeQualificationPolicy(observed) || !r.exactManagedQualificationPolicy(observed) {
				return state, dborderowner.ErrDenied
			}
		case "ValidatingAdmissionPolicyBinding":
			if !exactManagedQualificationBinding(observed, guard) {
				return state, dborderowner.ErrDenied
			}
		case "Role":
			if !exactManagedQualificationRole(observed) {
				return state, dborderowner.ErrDenied
			}
		case "ValidatingWebhookConfiguration":
			if !qualificationHelmObject(observed, "iori", "prt-iori") {
				return state, dborderowner.ErrDenied
			}
			if _, err := dbordereffect.VerifyCNPGQualificationWebhook(observed.Raw, cfg.Namespace, cfg.Actor, cfg.LiveWebhookConfig, webhook, endpoint); err != nil {
				return state, err
			}
		case "Deployment":
			if !activeQualificationOperator(observed, cfg.OperatorContainer, operatorImage) {
				return state, dborderowner.ErrUnavailable
			}
		}
		_, _ = fmt.Fprintf(stamp, "%s\x00%s\x00%d\x00", resource.path(), observed.Metadata.UID, observed.Metadata.Generation)
		_, _ = fmt.Fprintf(revisions, "%s\x00%s\x00", resource.path(), observed.Metadata.ResourceVersion)
	}
	roleBinding := qualificationResource{qualificationRBAC, "RoleBinding", "rolebindings", ns, guard, ""}
	observed, err := r.read(ctx, token, roleBinding)
	if err != nil {
		return state, err
	}
	state.binding = observed.Metadata
	_, _ = fmt.Fprintf(stamp, "%s\x00%s\x00%x", roleBinding.path(), state.binding.UID, endpoint.CABundleSHA256)
	state.stamp, state.revisions = fmt.Sprintf("%x", stamp.Sum(nil)), fmt.Sprintf("%x", revisions.Sum(nil))
	if managedQualificationAccess(observed, guard, false) && state.binding.Annotations[qualificationActivationAnnotation] == state.stamp {
		state.active = true
		return state, nil
	}
	if !managedQualificationAccess(observed, guard, true) {
		return state, dborderowner.ErrDenied
	}
	return state, nil
}

func qualificationHelmObject(observed qualificationObservation, release, namespace string) bool {
	m := observed.Metadata
	return len(m.OwnerReferences) == 0 && m.Labels["app.kubernetes.io/managed-by"] == "Helm" &&
		m.Annotations["meta.helm.sh/release-name"] == release && m.Annotations["meta.helm.sh/release-namespace"] == namespace
}

func shortLivedQualificationAccount(observed qualificationObservation) bool {
	var enabled *bool
	var secrets []json.RawMessage
	return json.Unmarshal(observed.Material["automountServiceAccountToken"], &enabled) == nil && enabled != nil && !*enabled &&
		(len(observed.Material["secrets"]) == 0 || json.Unmarshal(observed.Material["secrets"], &secrets) == nil && len(secrets) == 0)
}

func (r *CNPGQualificationProfileReader) exactManagedQualificationPolicy(observed qualificationObservation) bool {
	want, err := dbordereffect.CNPGManagedQualificationPolicySpec(r.config.Namespace.NamespaceUID, r.config.Actor)
	if err != nil || !qualificationHelmObject(observed, "iori", "prt-iori") {
		return false
	}
	var spec map[string]any
	if json.Unmarshal(observed.Material["spec"], &spec) != nil {
		return false
	}
	match, _ := spec["matchConstraints"].(map[string]any)
	for _, key := range []string{"namespaceSelector", "objectSelector"} {
		if selector, ok := match[key].(map[string]any); ok && len(selector) == 0 {
			delete(match, key)
		}
	}
	actual, _ := json.Marshal(spec)
	return qualificationJSONEquals(actual, want)
}

func exactManagedQualificationBinding(observed qualificationObservation, guard string) bool {
	if !qualificationHelmObject(observed, "iori", "prt-iori") {
		return false
	}
	var spec struct {
		PolicyName        string
		ValidationActions []string
	}
	if json.Unmarshal(observed.Material["spec"], &spec) != nil ||
		!qualificationJSONEquals(observed.Material["spec"], map[string]any{"policyName": spec.PolicyName, "validationActions": spec.ValidationActions}) {
		return false
	}
	slices.Sort(spec.ValidationActions)
	return spec.PolicyName == guard && slices.Equal(spec.ValidationActions, []string{"Audit", "Deny"})
}

func exactManagedQualificationRole(observed qualificationObservation) bool {
	return qualificationHelmObject(observed, "iori", "prt-iori") &&
		qualificationJSONEquals(observed.Material["rules"], []map[string]any{{"apiGroups": []string{"postgresql.cnpg.io"},
			"resources": []string{"clusters", "databases", "databaseroles"}, "verbs": []string{"create"}}})
}

func managedQualificationSubject() []map[string]string {
	return []map[string]string{{"kind": "ServiceAccount", "name": dbordereffect.CNPGQualificationActorName, "namespace": "prt-cnpg"}}
}

func managedQualificationAccess(observed qualificationObservation, guard string, closed bool) bool {
	if !qualificationHelmObject(observed, "iori", "prt-iori") ||
		!qualificationJSONEquals(observed.Material["roleRef"], map[string]string{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": guard}) {
		return false
	}
	stamp, present := observed.Metadata.Annotations[qualificationActivationAnnotation]
	if closed {
		var subjects []json.RawMessage
		raw := observed.Material["subjects"]
		return present && stamp == "" && (len(raw) == 0 || json.Unmarshal(raw, &subjects) == nil && len(subjects) == 0)
	}
	return qualificationActivationDigest.MatchString(stamp) && qualificationJSONEquals(observed.Material["subjects"], managedQualificationSubject())
}

func qualificationJSONEquals(raw json.RawMessage, want any) bool {
	actual, err := jcs.Transform(raw)
	if err != nil {
		return false
	}
	expected, err := json.Marshal(want)
	if err != nil {
		return false
	}
	canonical, err := jcs.Transform(expected)
	return err == nil && bytes.Equal(actual, canonical)
}

func validQualificationToken(token string) bool {
	return len(token) <= 16<<10 && qualificationToken.MatchString(token)
}

func (r *CNPGQualificationProfileReader) verifyManagedQualificationWriter(ctx context.Context, token, uid string) error {
	const path = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
	status, raw, err := r.qualificationExchange(ctx, http.MethodPost, path, nil, token, "application/json",
		[]byte(`{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`))
	var review struct {
		APIVersion, Kind string
		Status           struct {
			UserInfo struct{ Username, UID string }
		}
	}
	if err != nil || status != http.StatusCreated || json.Unmarshal(raw, &review) != nil || review.APIVersion != "authentication.k8s.io/v1" || review.Kind != "SelfSubjectReview" ||
		review.Status.UserInfo.Username != managedQualificationWriter || review.Status.UserInfo.UID != uid {
		return dborderowner.ErrDenied
	}
	return nil
}

func (r *CNPGQualificationProfileReader) probeManagedQualificationGuard(ctx context.Context, token string) error {
	nonce, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	manager := dbordereffect.CNPGQualificationProbePrefix + nonce.String()
	const path = "/apis/postgresql.cnpg.io/v1/namespaces/prt-cnpg/databases"
	const body = `{"apiVersion":"postgresql.cnpg.io/v1","kind":"Database","metadata":{"namespace":"prt-cnpg","name":"` + dbordereffect.CNPGQualificationProbeName + `"},"spec":{"cluster":{"name":"iori-000000000000000000000000-pg"},"name":"qualification_guard_probe","owner":"app_migration","databaseReclaimPolicy":"retain"}}`
	status, raw, err := r.qualificationExchange(ctx, http.MethodPost, path, url.Values{
		"dryRun": {"All"}, "fieldValidation": {"Strict"}, "fieldManager": {manager},
	}, token, "application/json", []byte(body))
	if err != nil || status != http.StatusForbidden || !dbordereffect.CNPGQualificationProbeStatus(raw, r.config.GuardName, manager) {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (r *CNPGQualificationProfileReader) publishManagedQualificationAccess(ctx context.Context, writerToken, readToken, webhook string,
	endpoint dbordereffect.CNPGWriterGuardWebhookEndpoint, state managedQualificationActivation,
) error {
	resource := qualificationResource{qualificationRBAC, "RoleBinding", "rolebindings", r.config.Namespace.Namespace, r.config.GuardName, ""}
	body, err := managedQualificationAccessPatch(state.binding, state.stamp)
	if err != nil {
		return dborderowner.ErrInvalid
	}
	// The patch can commit before the client loses its response. Never replay
	// it from here. Verify the guarded state through an independent read.
	_, _, _ = r.qualificationExchange(ctx, http.MethodPatch, resource.path(), nil, writerToken, "application/json-patch+json", body)
	actual, err := r.readManagedQualificationActivation(ctx, readToken, webhook, endpoint)
	if err != nil || !actual.active || actual.stamp != state.stamp || actual.revisions != state.revisions ||
		actual.binding.UID != state.binding.UID || actual.binding.ResourceVersion == state.binding.ResourceVersion || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (r *CNPGQualificationProfileReader) probeManagedQualificationAccess(ctx context.Context, token string, binding qualificationMetadata) error {
	resource := qualificationResource{qualificationRBAC, "RoleBinding", "rolebindings", r.config.Namespace.Namespace, r.config.GuardName, ""}
	body, err := managedQualificationAccessPatch(binding, "")
	if err != nil {
		return dborderowner.ErrInvalid
	}
	status, raw, err := r.qualificationExchange(ctx, http.MethodPatch, resource.path(), url.Values{"dryRun": {"All"}}, token, "application/json-patch+json", body)
	if err != nil || status != http.StatusForbidden || !dbordereffect.CNPGQualificationAccessProbeStatus(raw, r.config.GuardName) {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func managedQualificationAccessPatch(binding qualificationMetadata, stamp string) ([]byte, error) {
	return json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": binding.UID},
		{"op": "test", "path": "/metadata/resourceVersion", "value": binding.ResourceVersion},
		{"op": "test", "path": qualificationActivationPointer, "value": ""},
		{"op": "replace", "path": qualificationActivationPointer, "value": stamp},
		{"op": "add", "path": "/subjects", "value": managedQualificationSubject()},
	})
}

func (r *CNPGQualificationProfileReader) qualificationExchange(ctx context.Context, method, path string, query url.Values, token, contentType string,
	body []byte,
) (int, []byte, error) {
	endpoint := r.api
	endpoint.Path, endpoint.RawQuery = path, query.Encode()
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Cache-Control", "no-store")
	response, err := r.client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	const limit = 32 << 10
	if err != nil || media != "application/json" || response.ContentLength > limit {
		return 0, nil, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(raw) > limit || ctx.Err() != nil {
		return 0, nil, dborderowner.ErrUnavailable
	}
	canonical, err := jcs.Transform(raw)
	return response.StatusCode, canonical, err
}
