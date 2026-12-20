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
	"path/filepath"
	"time"
)

const (
	consumerCATrustDir     = "/var/run/iori/consumer-ca"
	consumerCAManagerLabel = "openbao-platform-controller"
	consumerCAFieldManager = "iori-openbao-platform"
)

type consumerCAGroup struct {
	namespace    string
	secrets      []cnpgPublicSecret
	beforeCreate func(context.Context) error
}

// ReconcileConsumerCAs publishes the validated public CA material to the fixed
// PostgreSQL, Kyverno and OpenBao Issuer Secret destinations.
func ReconcileConsumerCAs(ctx context.Context, origin string) error {
	profile, err := configuredKindPKIProfile()
	if err != nil {
		return err
	}
	api, err := openPlatformAPIOrigin(origin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()

	now := time.Now()
	anchors, err := projectedPlatformTrust(now, profile, func(name string) ([]byte, error) {
		return readProjected(filepath.Join(consumerCATrustDir, name))
	})
	if err != nil {
		return err
	}
	if err := verifyDatabasePlatformInstallation(ctx, anchors); err != nil {
		return errors.New("OpenBao database PKI or platform credential verification failed")
	}
	groups, err := verifiedConsumerCAProfile(now, profile, func(name string) ([]byte, error) {
		return []byte(anchors[name]), nil
	})
	if err != nil {
		return err
	}
	return api.reconcileConsumerCAs(ctx, groups)
}

// Check all projections against the receipt from the original OpenBao
// bootstrap before reporting readiness or publishing any consumer Secret.
// A partial refresh, even with valid individual certificates, fails this pass.
func projectedPlatformTrust(now time.Time, profile kindPKIProfile, read func(string) ([]byte, error)) (map[string]string, error) {
	keys := []string{"root.crt"}
	for _, authority := range profile.authorities() {
		keys = append(keys, authority+".ca.crt")
		if isDatabaseIssuer(authority) {
			keys = append(keys, authority+".anchor.crt")
		}
	}
	anchors := make(map[string]string, len(keys))
	for _, key := range keys {
		raw, err := read(key)
		if err != nil || len(raw) == 0 {
			return nil, fmt.Errorf("missing trust-manager projection for %s", key)
		}
		anchors[key] = string(raw)
	}
	encoded, err := json.Marshal(anchors)
	if err != nil {
		return nil, errors.New("cannot encode projected trust-manager anchors")
	}
	expected, err := read("openbao-pki.sha256")
	if err != nil || string(expected) != digest(encoded) {
		return nil, errors.New("trust-manager projections differ from the sealed OpenBao PKI")
	}
	if err := validateKindAnchors(anchors, now, profile); err != nil {
		return nil, err
	}
	return anchors, nil
}

func verifiedConsumerCAProfile(now time.Time, profile kindPKIProfile, read func(string) ([]byte, error)) ([]consumerCAGroup, error) {
	root, err := read("root.crt")
	if err != nil {
		return nil, errors.New("missing the projected OpenBao platform root for consumer CAs")
	}
	groups := make([]consumerCAGroup, 0, 4)
	for _, namespace := range []string{"prt-iori", "prt-kaname"} {
		profile, err := cnpgProfileForNamespace(namespace)
		if err != nil {
			return nil, err
		}
		authority := profile.app + "-postgres"
		issuer, err := read(authority + ".ca.crt")
		if err != nil {
			return nil, fmt.Errorf("missing the projected %s issuer", authority)
		}
		anchor, err := read(authority + ".anchor.crt")
		if err != nil {
			return nil, fmt.Errorf("missing the projected %s trust anchor", authority)
		}
		certificate, err := cnpgPublicAuthority(root, issuer, anchor, authority, now)
		if err != nil {
			return nil, fmt.Errorf("invalid projected %s trust anchor: %w", authority, err)
		}
		groups = append(groups, consumerCAGroup{namespace: namespace, secrets: []cnpgPublicSecret{
			consumerCASecret(namespace, authority+"-ca", "ca.crt", certificate),
		}})
	}
	// A tenant connection is verified against the sealed platform root. It
	// carries the intermediate in the server chain. The system databases
	// above keep their dedicated same-key client and server anchors.
	if profile == databaseKindPKIProfile {
		groups = append(groups, consumerCAGroup{namespace: "prt-cnpg", secrets: []cnpgPublicSecret{
			consumerCASecret("prt-cnpg", "iori-cnpg-server-ca", "ca.crt", root),
		}})
	}
	webhooks, err := verifiedKyvernoPublicCAs(now, func(name string) ([]byte, error) {
		if name == "root.crt" {
			return root, nil
		}
		return read(name)
	})
	if err != nil {
		return nil, err
	}
	kyverno := consumerCAGroup{namespace: kyvernoProfileNamespace}
	for _, webhook := range webhooks {
		kyverno.secrets = append(kyverno.secrets, consumerCASecret(kyverno.namespace, webhook.secretName, "tls.crt", webhook.certificate))
	}
	// The catalogue already proved the serving issuer. The open port must
	// independently confirm this exact trust before the Issuer uses it.
	serving, err := read(consumerCAServingAnchor)
	if err != nil || len(serving) == 0 {
		return nil, errors.New("missing projected OpenBao serving issuer for consumer CAs")
	}
	return append(groups, kyverno, consumerCAGroup{
		namespace: openBaoNamespace,
		secrets:   []cnpgPublicSecret{consumerCASecret(openBaoNamespace, consumerCAServingName, "ca.crt", serving)},
		beforeCreate: func(ctx context.Context) error {
			return verifyConsumerServingCA(ctx, serving)
		},
	}), nil
}

func consumerCASecret(namespace, name, key string, certificate []byte) cnpgPublicSecret {
	return cnpgPublicSecret{
		APIVersion: "v1", Kind: "Secret", Type: "Opaque", Immutable: true,
		Metadata: cnpgPublicMetadata{configMetadata: configMetadata{
			Namespace: namespace, Name: name,
			Labels: map[string]string{"app.kubernetes.io/managed-by": consumerCAManagerLabel},
		}},
		Data: projectedFiles{key: certificate},
	}
}

func (api *kubernetesAPI) reconcileConsumerCAs(ctx context.Context, groups []consumerCAGroup) error {
	var problems []error
	for _, group := range groups {
		active, err := api.consumerCANamespaceActive(ctx, group.namespace)
		if err != nil {
			problems = append(problems, fmt.Errorf("consumer CA namespace %s: %w", group.namespace, err))
			continue
		}
		if !active {
			continue
		}
		for _, want := range group.secrets {
			if err := api.reconcileConsumerCA(ctx, want, group.beforeCreate); err != nil {
				problems = append(problems, fmt.Errorf("consumer CA %s/%s: %w", group.namespace, want.Metadata.Name, err))
			}
		}
	}
	return errors.Join(problems...)
}

func (api *kubernetesAPI) consumerCANamespaceActive(ctx context.Context, name string) (bool, error) {
	var namespace struct {
		APIVersion string         `json:"apiVersion"`
		Kind       string         `json:"kind"`
		Metadata   configMetadata `json:"metadata"`
		Status     struct {
			Phase string `json:"phase"`
		} `json:"status"`
	}
	err := api.get(ctx, "/api/v1/namespaces/"+name, &namespace)
	if errors.Is(err, errKubernetesNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	meta := namespace.Metadata
	if namespace.APIVersion != "v1" || namespace.Kind != "Namespace" || meta.Name != name ||
		meta.Namespace != "" || meta.UID == "" || meta.ResourceVersion == "" {
		return false, errors.New("invalid namespace identity")
	}
	if meta.DeletionTimestamp != nil || namespace.Status.Phase == "Terminating" {
		return false, nil
	}
	if namespace.Status.Phase != "Active" {
		return false, errors.New("unexpected namespace phase")
	}
	return true, nil
}

func (api *kubernetesAPI) reconcileConsumerCA(ctx context.Context, want cnpgPublicSecret, beforeCreate func(context.Context) error) error {
	path := "/api/v1/namespaces/" + want.Metadata.Namespace + "/secrets/" + want.Metadata.Name
	var current cnpgPublicSecret
	err := api.get(ctx, path, &current)
	currentMatches := want.matches(current)
	current.Data.wipe()
	if err == nil {
		if !currentMatches {
			return errors.New("the existing Secret differs from its verified public CA")
		}
		return nil
	}
	if !errors.Is(err, errKubernetesNotFound) {
		return err
	}
	if beforeCreate != nil {
		if err := beforeCreate(ctx); err != nil {
			return err
		}
	}

	payload, err := json.Marshal(map[string]any{
		"apiVersion": want.APIVersion,
		"kind":       want.Kind,
		"metadata": map[string]any{
			"name": want.Metadata.Name, "namespace": want.Metadata.Namespace, "labels": want.Metadata.Labels,
		},
		"type":      want.Type,
		"immutable": want.Immutable,
		"data":      want.Data,
	})
	if err != nil {
		return errors.New("could not encode the verified public CA")
	}
	endpoint := api.origin
	endpoint.Path = path
	endpoint.RawQuery = url.Values{"fieldManager": {consumerCAFieldManager}}.Encode()
	var created cnpgPublicSecret
	status, writeErr := api.requestAt(ctx, http.MethodPatch, endpoint, "application/apply-patch+yaml", http.StatusCreated, payload, &created)
	defer created.Data.wipe()

	var saved cnpgPublicSecret
	readErr := api.get(ctx, path, &saved)
	defer saved.Data.wipe()
	if readErr != nil || !want.matches(saved) {
		return errors.Join(errors.New("could not confirm the public CA Secret"), writeErr, readErr)
	}
	if status == http.StatusCreated {
		if writeErr != nil || !want.matches(created) || created.Metadata.UID != saved.Metadata.UID {
			return errors.Join(errors.New("could not confirm the created public CA Secret identity"), writeErr)
		}
		return nil
	}
	// A lost response or concurrent creation can leave the exact intended
	// object installed. Do not replay the write. Other statuses, including 200
	// on an existing object and permission denials, are not create outcomes.
	if status == 0 || status == http.StatusConflict || status >= http.StatusInternalServerError {
		return nil
	}
	return errors.Join(errors.New("the public CA apply did not create the expected Secret"), writeErr)
}
