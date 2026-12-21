// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	platformTrustPlanPath = "/var/run/iori/trust-plan/distribution.json"
	trustBundleAPIVersion = "trust.cert-manager.io/v1alpha1"
	trustBundlePath       = "/apis/" + trustBundleAPIVersion + "/bundles/"
	trustBundleOwnerName  = "trust-manager-platform-owners"
	trustBundleOwnerAPI   = "rbac.authorization.k8s.io/v1"
	trustBundleOwnerPath  = "/apis/" + trustBundleOwnerAPI + "/clusterroles/" + trustBundleOwnerName
	trustBundleManager    = "iori-openbao-platform-controller"
	trustBundleFieldOwner = "iori-openbao-trust"
	trustManagedByLabel   = "app.kubernetes.io/managed-by"
	trustBundleWorkers    = 4
)

type platformTrustBundle struct {
	name string
	spec map[string]any
}

func platformTrustKeys(profile kindPKIProfile) []string {
	keys := []string{"root.crt"}
	for _, authority := range profile.authorities() {
		keys = append(keys, authority+".ca.crt")
		if isDatabaseIssuer(authority) {
			keys = append(keys, authority+".anchor.crt")
		}
	}
	return keys
}

func parsePlatformTrustPlan(raw []byte, profile kindPKIProfile) ([]platformTrustBundle, error) {
	distribution, err := nativecreate.DecodeObject(raw)
	if err != nil {
		return nil, errors.New("invalid OpenBao trust distribution JSON")
	}
	keys := platformTrustKeys(profile)
	if len(distribution) != len(keys) {
		return nil, errors.New("OpenBao trust distribution keys differ from the certificate profile")
	}
	slices.Sort(keys)
	bundles := make([]platformTrustBundle, 0, len(keys))
	names := make(map[string]bool, len(keys))
	for _, key := range keys {
		namespaces, ok := distribution[key].([]any)
		if !ok || !validPlatformTrustNamespaces(namespaces) {
			return nil, fmt.Errorf("invalid OpenBao trust distribution for %s", key)
		}
		bundle := newPlatformTrustBundle(key, namespaces)
		if names[bundle.name] {
			return nil, fmt.Errorf("duplicate OpenBao trust Bundle name %s", bundle.name)
		}
		names[bundle.name] = true
		bundles = append(bundles, bundle)
	}
	return bundles, nil
}

func validPlatformTrustNamespaces(values []any) bool {
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		namespace, _ := value.(string)
		switch namespace {
		case "prt-cnpg", "prt-envoy", "prt-iori", "prt-kaname", "prt-kyverno", "prt-observability",
			"prt-oci-publish", openBaoNamespace, "prt-zot":
		default:
			return false
		}
		if seen[namespace] {
			return false
		}
		seen[namespace] = true
	}
	// Every authority is projected into the platform controller for verification.
	return seen[openBaoNamespace]
}

func newPlatformTrustBundle(key string, namespaces []any) platformTrustBundle {
	name, targetKey := "", "ca.crt"
	switch key {
	case "root.crt":
		name = "trust-openbao-root"
	case "kaname-postgres.ca.crt":
		name, targetKey = "bao-certificates-trust", key
	default:
		if stem, anchor := strings.CutSuffix(key, ".anchor.crt"); anchor {
			name = "trust-" + stem + "-anchor"
		} else {
			name = "trust-" + strings.TrimSuffix(key, ".ca.crt")
		}
	}
	return platformTrustBundle{name: name, spec: map[string]any{
		"sources": []any{map[string]any{"configMap": map[string]any{"name": trustManagerPublicMap, "key": key}}},
		"target": map[string]any{
			"configMap": map[string]any{"key": targetKey},
			"namespaceSelector": map[string]any{"matchExpressions": []any{
				map[string]any{"key": "kubernetes.io/metadata.name", "operator": "In", "values": namespaces},
			}},
		},
	}}
}

func (api *kubernetesAPI) reconcilePlatformTrustBundles(ctx context.Context, profile kindPKIProfile) error {
	raw, err := readProjected(platformTrustPlanPath)
	if err != nil {
		return errors.New("missing mounted OpenBao trust distribution")
	}
	plan, err := parsePlatformTrustPlan(raw, profile)
	if err != nil {
		return err
	}
	return api.verifyPlatformTrustBundles(ctx, plan)
}

func (api *kubernetesAPI) verifyPlatformTrustBundles(ctx context.Context, plan []platformTrustBundle) error {
	if err := api.verifyTrustBundleWebhook(ctx); err != nil {
		return err
	}
	ownerUID, err := api.platformTrustBundleOwner(ctx)
	if err != nil {
		return err
	}
	// Inspect the entire inventory before creating any of its missing members.
	missing := make([]bool, len(plan))
	reads, readCtx := errgroup.WithContext(ctx)
	reads.SetLimit(trustBundleWorkers)
	for i, want := range plan {
		reads.Go(func() error {
			if err := readCtx.Err(); err != nil {
				return err
			}
			_, err := api.readPlatformTrustBundle(readCtx, want, ownerUID)
			if errors.Is(err, errKubernetesNotFound) {
				missing[i] = true
				return nil
			}
			return err
		})
	}
	if err := reads.Wait(); err != nil {
		return err
	}

	var absent []platformTrustBundle
	for i, want := range plan {
		if missing[i] {
			absent = append(absent, want)
		}
	}
	if err := api.confirmPlatformTrustBundleOwner(ctx, ownerUID); err != nil || len(absent) == 0 {
		return err
	}
	// A single create establishes that admission is serving before the
	// remaining independent creates use bounded concurrency.
	if err := api.createPlatformTrustBundle(ctx, absent[0], ownerUID); err != nil {
		return err
	}
	writes, writeCtx := errgroup.WithContext(ctx)
	writes.SetLimit(trustBundleWorkers)
	for _, want := range absent[1:] {
		writes.Go(func() error {
			if err := writeCtx.Err(); err != nil {
				return err
			}
			return api.createPlatformTrustBundle(writeCtx, want, ownerUID)
		})
	}
	if err := writes.Wait(); err != nil {
		return err
	}
	return api.confirmPlatformTrustBundleOwner(ctx, ownerUID)
}

func (api *kubernetesAPI) confirmPlatformTrustBundleOwner(ctx context.Context, expected string) error {
	uid, err := api.platformTrustBundleOwner(ctx)
	if err != nil {
		return err
	}
	if uid != expected {
		return errors.New("the OpenBao trust Bundle owner changed during reconciliation")
	}
	return nil
}

func (api *kubernetesAPI) platformTrustBundleOwner(ctx context.Context) (string, error) {
	var raw json.RawMessage
	if err := api.get(ctx, trustBundleOwnerPath, &raw); err != nil {
		return "", fmt.Errorf("read the OpenBao trust Bundle owner: %w", err)
	}
	document, err := nativecreate.DecodeObject(raw)
	meta, uid := liveClusterTrustObject(document, trustBundleOwnerAPI, "ClusterRole", trustBundleOwnerName)
	if err != nil || uid == "" || !helmTrustOwner(meta, "openbao", openBaoNamespace) {
		return "", errors.New("invalid Helm owner for the OpenBao trust Bundles")
	}
	return uid, nil
}

func liveClusterTrustObject(object map[string]any, version, kind, name string) (map[string]any, string) {
	meta, _ := object["metadata"].(map[string]any)
	uid, _ := meta["uid"].(string)
	revision, _ := meta["resourceVersion"].(string)
	namespace := meta["namespace"]
	if object["apiVersion"] != version || object["kind"] != kind || meta["name"] != name ||
		(namespace != nil && namespace != "") || !entityID.MatchString(uid) ||
		uid == "00000000-0000-0000-0000-000000000000" || revision == "" ||
		meta["deletionTimestamp"] != nil || meta["deletionGracePeriodSeconds"] != nil {
		return nil, ""
	}
	return meta, uid
}

func helmTrustOwner(meta map[string]any, release, namespace string) bool {
	labels, _ := meta["labels"].(map[string]any)
	annotations, _ := meta["annotations"].(map[string]any)
	return labels[trustManagedByLabel] == "Helm" && annotations[releaseOwner] == release &&
		annotations["meta.helm.sh/release-namespace"] == namespace && emptyJSONArray(meta["ownerReferences"])
}

func emptyJSONArray(value any) bool {
	items, ok := value.([]any)
	return value == nil || (ok && len(items) == 0)
}

func trustBundleOwnerReference(uid string) map[string]any {
	return map[string]any{
		"apiVersion": trustBundleOwnerAPI, "kind": "ClusterRole", "name": trustBundleOwnerName,
		"uid": uid, "controller": true, "blockOwnerDeletion": false,
	}
}

func (want platformTrustBundle) path() string { return trustBundlePath + want.name }

func (want platformTrustBundle) document(ownerUID string) map[string]any {
	return map[string]any{
		"apiVersion": trustBundleAPIVersion, "kind": "Bundle",
		"metadata": map[string]any{
			"name": want.name, "labels": map[string]any{trustManagedByLabel: trustBundleManager},
			"ownerReferences": []any{trustBundleOwnerReference(ownerUID)},
		},
		"spec": want.spec,
	}
}

func (want platformTrustBundle) matchingUID(raw json.RawMessage, ownerUID string) (string, error) {
	document, err := nativecreate.DecodeObject(raw)
	meta, uid := liveClusterTrustObject(document, trustBundleAPIVersion, "Bundle", want.name)
	if err != nil || uid == "" {
		return "", errors.New("invalid OpenBao trust Bundle identity")
	}
	if !reflect.DeepEqual(meta["labels"], map[string]any{trustManagedByLabel: trustBundleManager}) ||
		!reflect.DeepEqual(meta["ownerReferences"], []any{trustBundleOwnerReference(ownerUID)}) {
		return "", errors.New("unexpected OpenBao trust Bundle owner")
	}
	annotations, _ := meta["annotations"].(map[string]any)
	if _, named := annotations[releaseOwner]; named {
		return "", errors.New("unexpected Helm release annotation on OpenBao trust Bundle")
	}
	if _, namespaced := annotations["meta.helm.sh/release-namespace"]; namespaced {
		return "", errors.New("unexpected Helm release annotation on OpenBao trust Bundle")
	}
	if !reflect.DeepEqual(document["spec"], want.spec) {
		return "", errors.New("OpenBao trust Bundle differs from the installed trust distribution")
	}
	return uid, nil
}

func (api *kubernetesAPI) readPlatformTrustBundle(ctx context.Context, want platformTrustBundle, ownerUID string) (string, error) {
	var raw json.RawMessage
	if err := api.get(ctx, want.path(), &raw); err != nil {
		return "", fmt.Errorf("read Bundle %s: %w", want.name, err)
	}
	uid, err := want.matchingUID(raw, ownerUID)
	if err != nil {
		return "", fmt.Errorf("verify Bundle %s: %w", want.name, err)
	}
	return uid, nil
}

func (api *kubernetesAPI) createPlatformTrustBundle(ctx context.Context, want platformTrustBundle, ownerUID string) error {
	payload, err := json.Marshal(want.document(ownerUID))
	if err != nil {
		return fmt.Errorf("encode Bundle %s: %w", want.name, err)
	}
	endpoint := api.origin
	endpoint.Path = want.path()
	endpoint.RawQuery = url.Values{"fieldManager": {trustBundleFieldOwner}}.Encode()
	var created json.RawMessage
	// A separate admission policy denies UPDATE for this service account,
	// including an apply racing with another creation after the named GET.
	status, writeErr := api.requestAt(ctx, http.MethodPatch, endpoint, "application/apply-patch+yaml", http.StatusCreated, payload, &created)
	switch {
	case status == http.StatusCreated:
		savedUID, readErr := api.readPlatformTrustBundle(ctx, want, ownerUID)
		createdUID, identityErr := want.matchingUID(created, ownerUID)
		if writeErr == nil && readErr == nil && identityErr == nil && savedUID == createdUID {
			return nil
		}
		return errors.Join(fmt.Errorf("could not confirm the creation and UID of Bundle %s", want.name), writeErr, readErr, identityErr)
	case status == 0 || status == http.StatusConflict || status >= http.StatusInternalServerError:
		// Confirm only an exact object after a lost response or a create race.
		// The next reconciliation can retry any Bundle that remains absent.
		if _, readErr := api.readPlatformTrustBundle(ctx, want, ownerUID); readErr != nil {
			return errors.Join(fmt.Errorf("could not confirm Bundle %s", want.name), writeErr, readErr)
		}
		return nil
	default:
		return errors.Join(fmt.Errorf("apply did not create Bundle %s", want.name), writeErr)
	}
}
