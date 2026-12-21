// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

const (
	nativeJobAccountNamespaceCEL = "request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$')"
	nativeJobNamespaceCEL        = "(request.resource.group == 'batch' && " + nativeJobAccountNamespaceCEL + ") || (request.resource.group == '' && request.name.matches('^acc[0-9a-hjkmnp-tv-z]{17}$'))"
	nativeJobPodOwnerCEL         = "(has(object.metadata.ownerReferences) && object.metadata.ownerReferences.exists(ref, has(ref.controller) && ref.controller && ref.apiVersion == 'batch/v1' && ref.kind == 'Job'))"
	nativeOldJobPodOwnerCEL      = "(request.operation == 'UPDATE' && has(oldObject.metadata.ownerReferences) && oldObject.metadata.ownerReferences.exists(ref, has(ref.controller) && ref.controller && ref.apiVersion == 'batch/v1' && ref.kind == 'Job'))"
	nativeJobPodLabelsCEL        = "(has(object.metadata.labels) && ('batch.kubernetes.io/controller-uid' in object.metadata.labels || 'controller-uid' in object.metadata.labels))"
	nativeOldJobPodLabelsCEL     = "(has(oldObject.metadata.labels) && ('batch.kubernetes.io/controller-uid' in oldObject.metadata.labels || 'controller-uid' in oldObject.metadata.labels))"
	nativeJobPodMutationCEL      = "request.userInfo.username == '" + NativeJobPodCreator + "' || " + nativeJobPodOwnerCEL
	nativeJobPodValidationCEL    = nativeJobPodMutationCEL + " || " + nativeOldJobPodOwnerCEL +
		" || " + nativeJobPodLabelsCEL + " || (request.operation == 'UPDATE' && " + nativeOldJobPodLabelsCEL + ")"
)

type nativeJobWebhook struct {
	Name                    string                      `json:"name"`
	FailurePolicy           string                      `json:"failurePolicy"`
	MatchPolicy             string                      `json:"matchPolicy"`
	SideEffects             string                      `json:"sideEffects"`
	ReinvocationPolicy      string                      `json:"reinvocationPolicy,omitempty"`
	TimeoutSeconds          int                         `json:"timeoutSeconds"`
	AdmissionReviewVersions []string                    `json:"admissionReviewVersions"`
	Client                  nativeJobWebhookClient      `json:"clientConfig"`
	Rules                   []nativeJobWebhookRule      `json:"rules"`
	MatchConditions         []nativeJobWebhookCondition `json:"matchConditions"`
	NamespaceSelector       json.RawMessage             `json:"namespaceSelector,omitempty"`
	ObjectSelector          json.RawMessage             `json:"objectSelector,omitempty"`
}

type nativeJobWebhookClient struct {
	Service  nativeJobWebhookService `json:"service"`
	CABundle []byte                  `json:"caBundle"`
}

type nativeJobWebhookService struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	Port      int    `json:"port"`
}

type nativeJobWebhookRule struct {
	Operations []string `json:"operations"`
	APIGroups  []string `json:"apiGroups"`
	Versions   []string `json:"apiVersions"`
	Resources  []string `json:"resources"`
	Scope      string   `json:"scope"`
}

type nativeJobWebhookCondition struct {
	Name       string `json:"name"`
	Expression string `json:"expression"`
}

func (c *NativeJobAdmissionCoverage) expectedHooks() (nativeJobWebhook, nativeJobWebhook) {
	webhook := nativeJobWebhook{FailurePolicy: "Fail", MatchPolicy: "Exact", SideEffects: "NoneOnDryRun", TimeoutSeconds: 5,
		AdmissionReviewVersions: []string{"v1"}, Client: nativeJobWebhookClient{CABundle: c.config.CABundle,
			Service: nativeJobWebhookService{Namespace: c.config.ServiceNamespace, Name: c.config.ServiceName, Port: 443}}}
	job, pod := webhook, webhook
	job.Name, job.Client.Service.Path = NativeJobWebhookName, NativeJobAdmissionPath
	job.Rules = []nativeJobWebhookRule{
		{Operations: []string{"CREATE", "UPDATE", "DELETE"}, APIGroups: []string{"batch"}, Versions: []string{"v1"},
			Resources: []string{"jobs", "jobs/status"}, Scope: "Namespaced"},
		{Operations: []string{"UPDATE", "DELETE"}, APIGroups: []string{""}, Versions: []string{"v1"},
			Resources: []string{"namespaces", "namespaces/status", "namespaces/finalize"}, Scope: "Cluster"},
	}
	job.MatchConditions = []nativeJobWebhookCondition{{Name: "account-job-or-namespace", Expression: nativeJobNamespaceCEL}}
	pod.Name, pod.Client.Service.Path = NativeJobPodWebhookName, NativeJobPodAdmissionPath
	pod.Rules = []nativeJobWebhookRule{
		{Operations: []string{"CREATE", "UPDATE"}, APIGroups: []string{""}, Versions: []string{"v1"}, Resources: []string{"pods"}, Scope: "Namespaced"},
		{Operations: []string{"UPDATE"}, APIGroups: []string{""}, Versions: []string{"v1"}, Resources: []string{"pods/ephemeralcontainers"}, Scope: "Namespaced"},
	}
	pod.MatchConditions = []nativeJobWebhookCondition{{Name: "account-namespace", Expression: nativeJobAccountNamespaceCEL},
		{Name: "protected-job-pod", Expression: nativeJobPodValidationCEL}}
	return job, pod
}

func (c *NativeJobAdmissionCoverage) expectedMutation() nativeJobWebhook {
	_, pod := c.expectedHooks()
	pod.Client.Service.Path = NativeJobPodMutationPath
	pod.Rules = []nativeJobWebhookRule{{Operations: []string{"CREATE"}, APIGroups: []string{""}, Versions: []string{"v1"},
		Resources: []string{"pods"}, Scope: "Namespaced"}}
	pod.MatchConditions[1].Expression = nativeJobPodMutationCEL
	pod.SideEffects, pod.ReinvocationPolicy = "None", "Never"
	return pod
}

func confirmNativeJobWebhookRules(hooks []json.RawMessage, expected []nativeJobWebhook, uid UID) (string, error) {
	seen := make(map[string]bool, len(expected))
	for _, raw := range hooks {
		var name string
		if readObject(raw, map[string]any{"name": &name}) != nil {
			return "", ErrProfileIdentityMismatch
		}
		var want *nativeJobWebhook
		for i := range expected {
			if expected[i].Name == name {
				want = &expected[i]
				break
			}
		}
		if want == nil {
			continue
		}
		var hook nativeJobWebhook
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if seen[name] || dec.Decode(&hook) != nil ||
			!emptyNativeJobSelector(hook.NamespaceSelector) || !emptyNativeJobSelector(hook.ObjectSelector) {
			return "", ErrProfileIdentityMismatch
		}
		hook.NamespaceSelector, hook.ObjectSelector = nil, nil
		hook.Client.CABundle = canonicalJobAdmissionCABundle(hook.Client.CABundle)
		for i := range hook.MatchConditions {
			hook.MatchConditions[i].Expression = strings.Join(strings.Fields(hook.MatchConditions[i].Expression), " ")
		}
		if !reflect.DeepEqual(hook, *want) {
			return "", ErrProfileIdentityMismatch
		}
		seen[name] = true
	}
	if len(seen) != len(expected) {
		return "", ErrProfileIdentityMismatch
	}
	encoded, err := json.Marshal(struct {
		UID   UID
		Hooks []nativeJobWebhook
	}{UID: uid, Hooks: expected})
	if err != nil {
		return "", ErrUnavailable
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(append([]byte("iori/job-pod-admission/v1\x00"), encoded...))), nil
}

// trust-manager may omit the LF that cainjector preserves after the final PEM
// footer. Keep all other bytes, including other trailing whitespace, exact.
func canonicalJobAdmissionCABundle(bundle []byte) []byte {
	if !bytes.HasSuffix(bundle, []byte("-----END CERTIFICATE-----")) {
		return bundle
	}
	canonical := make([]byte, len(bundle)+1)
	copy(canonical, bundle)
	canonical[len(bundle)] = '\n'
	return canonical
}

func jobAdmissionProfileDigest(validating, mutating string) string {
	digestData := "iori/job-admission-profile/v1\x00" + validating + "\x00" + mutating
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(digestData)))
}

func emptyNativeJobSelector(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	return len(raw) == 0 || json.Unmarshal(raw, &fields) == nil && len(fields) == 0
}
