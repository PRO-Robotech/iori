// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	trustWebhookAPI  = "admissionregistration.k8s.io/v1"
	trustWebhookName = "trust-manager"
	trustWebhookPath = "/apis/" + trustWebhookAPI + "/validatingwebhookconfigurations/" + trustWebhookName
)

// Check that the pinned admission registration is in place before creating
// any Bundle. An unavailable endpoint then fails the named apply itself.
func (api *kubernetesAPI) verifyTrustBundleWebhook(ctx context.Context) error {
	var raw json.RawMessage
	if err := api.get(ctx, trustWebhookPath, &raw); err != nil {
		return fmt.Errorf("read the trust-manager validating webhook: %w", err)
	}
	document, err := nativecreate.DecodeObject(raw)
	meta, uid := liveClusterTrustObject(document, trustWebhookAPI, "ValidatingWebhookConfiguration", trustWebhookName)
	annotations, _ := meta["annotations"].(map[string]any)
	hooks, _ := document["webhooks"].([]any)
	if err != nil || uid == "" || !helmTrustOwner(meta, trustWebhookName, trustManagerNamespace) ||
		annotations["cert-manager.io/inject-ca-from-secret"] != trustManagerNamespace+"/trust-manager-tls" ||
		annotations["cert-manager.io/inject-ca-from"] != nil || annotations["cert-manager.io/inject-apiserver-ca"] != nil ||
		len(hooks) != 1 || !validTrustBundleWebhook(hooks[0]) {
		return errors.New("trust-manager validating webhook registration or CA injection is not ready")
	}
	return nil
}

func validTrustBundleWebhook(value any) bool {
	hook, _ := value.(map[string]any)
	client, _ := hook["clientConfig"].(map[string]any)
	ca, _ := client["caBundle"].(string)
	service, _ := client["service"].(map[string]any)
	port, _ := service["port"].(json.Number)
	rules, _ := hook["rules"].([]any)
	return hook["name"] == "trust.cert-manager.io" && hook["failurePolicy"] == "Fail" && hook["sideEffects"] == "None" &&
		reflect.DeepEqual(hook["admissionReviewVersions"], []any{"v1"}) &&
		emptyJSONObject(hook["namespaceSelector"]) && emptyJSONObject(hook["objectSelector"]) && emptyJSONArray(hook["matchConditions"]) &&
		len(client) == 2 && ca != "" && service["namespace"] == trustManagerNamespace && service["name"] == trustWebhookName &&
		service["path"] == "/validate-trust-cert-manager-io-v1alpha1-bundle" && (service["port"] == nil || port == "443") &&
		len(rules) == 1 && validTrustBundleWebhookRule(rules[0])
}

func validTrustBundleWebhookRule(value any) bool {
	rule, _ := value.(map[string]any)
	return reflect.DeepEqual(rule["apiGroups"], []any{"trust.cert-manager.io"}) &&
		reflect.DeepEqual(rule["apiVersions"], []any{"v1alpha1"}) &&
		reflect.DeepEqual(rule["operations"], []any{"CREATE", "UPDATE"}) &&
		reflect.DeepEqual(rule["resources"], []any{"bundles"}) &&
		(rule["scope"] == nil || rule["scope"] == "*" || rule["scope"] == "Cluster")
}

func emptyJSONObject(value any) bool {
	fields, ok := value.(map[string]any)
	return value == nil || (ok && len(fields) == 0)
}
