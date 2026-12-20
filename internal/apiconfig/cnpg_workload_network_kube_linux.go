//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	cnpgNetworkGuardName       = "iori-cnpg-workload-ingress"
	cnpgNetworkGuardSpecSHA256 = "c92dce4154101081a66b78c2e4b39b17a7c7d65c233e36d9232c09c8659f364c"
	cnpgNetworkObjectLimit     = 128 << 10
	cnpgNetworkPageLimit       = 4 << 20
)

type cnpgNetworkKubernetes struct {
	namespaceUID, origin string
	timeout              time.Duration
	credentials          func(context.Context) (string, error)
	client               *http.Client
}

type cnpgNetworkPolicyObject struct {
	APIVersion string                `json:"apiVersion"`
	Kind       string                `json:"kind"`
	Metadata   cnpgMaterialGrantMeta `json:"metadata"`
	Spec       cnpgNetworkPolicySpec `json:"spec"`
}

type cnpgNetworkPolicySpec struct {
	PodSelector cnpgNetworkSelector  `json:"podSelector"`
	PolicyTypes []string             `json:"policyTypes"`
	Ingress     []cnpgNetworkIngress `json:"ingress,omitempty"`
}

func (s *cnpgNetworkPolicySpec) UnmarshalJSON(data []byte) error {
	type fields cnpgNetworkPolicySpec
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*fields)(s))
}

type cnpgNetworkSelector struct {
	MatchLabels map[string]string `json:"matchLabels"`
}

type cnpgNetworkIngress struct {
	From  []cnpgNetworkPeer `json:"from"`
	Ports []cnpgNetworkPort `json:"ports"`
}

type cnpgNetworkPeer struct {
	NamespaceSelector cnpgNetworkSelector `json:"namespaceSelector"`
	PodSelector       cnpgNetworkSelector `json:"podSelector"`
}

type cnpgNetworkPort struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

func openCNPGNetworkKubernetes(cnpg *AssignmentDatabaseCNPG) (*cnpgNetworkKubernetes, error) {
	if cnpg == nil || cnpg.file.Kubernetes.ServerCA == nil || !cnpg.file.Kubernetes.ManagedQualification {
		return nil, dborderowner.ErrInvalid
	}
	cfg := cnpg.file.Kubernetes
	roots, err := LoadRoots(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	transport, err := dbordereffect.NewCNPGKubernetesTransport(cfg.CAFile, roots, cnpg.serverPin)
	if err != nil {
		return nil, err
	}
	return &cnpgNetworkKubernetes{namespaceUID: cfg.NamespaceUID, origin: cfg.Origin, timeout: cfg.Timeout.Value(),
		credentials: effectTokenFile(cfg.TokenFile, true),
		client:      &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (i cnpgNetworkIntent) policy(open bool) (cnpgNetworkPolicyObject, error) {
	var empty cnpgNetworkPolicyObject
	if !i.valid() {
		return empty, dborderowner.ErrDenied
	}
	label, err := i.Scope.DatabaseNetworkLabelValue()
	if err != nil {
		return empty, err
	}
	payload, err := json.Marshal(i)
	if err != nil || len(payload) > cnpgNetworkObjectLimit/2 {
		return empty, dborderowner.ErrInvalid
	}
	policy := cnpgNetworkPolicyObject{APIVersion: cnpgNetworkPolicyAPI, Kind: "NetworkPolicy",
		Metadata: cnpgMaterialGrantMeta{Name: i.name(), Namespace: cnpgNetworkPolicyNamespace,
			Labels: map[string]string{cnpgNetworkOwnerLabel: "true"},
			Annotations: map[string]string{cnpgNetworkIntentAnnotation: string(payload),
				cnpgNetworkAccountAnnotation: i.Scope.AccountID, cnpgNetworkEnvironmentAnnotation: i.Scope.EnvironmentID,
				cnpgNetworkLabelAnnotation: label},
			OwnerReferences: []cnpgMaterialGrantOwner{{APIVersion: "postgresql.cnpg.io/v1", Kind: "Cluster", Name: i.ClusterName, UID: i.ClusterUID}}},
		Spec: cnpgNetworkPolicySpec{PolicyTypes: []string{"Ingress"}, PodSelector: cnpgNetworkSelector{MatchLabels: map[string]string{
			"cnpg.io/cluster": i.ClusterName, "cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary",
		}}}}
	if open {
		policy.Spec.Ingress = []cnpgNetworkIngress{{From: []cnpgNetworkPeer{{
			NamespaceSelector: cnpgNetworkSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": i.Scope.AccountID}},
			PodSelector: cnpgNetworkSelector{MatchLabels: map[string]string{
				"iori.pro-robotech.io/environment-id": i.Scope.EnvironmentID, workloaddelivery.DatabaseNetworkLabel: label,
			}},
		}}, Ports: []cnpgNetworkPort{{Protocol: "TCP", Port: 5432}}}}
	}
	return policy, nil
}

func (k *cnpgNetworkKubernetes) apply(ctx context.Context, intent cnpgNetworkIntent, open, remove bool) error {
	if ctx.Err() != nil || intent.NamespaceUID != k.namespaceUID {
		return dborderowner.ErrDenied
	}
	token, err := k.credentials(ctx)
	if err != nil || validateCNPGProxyToken(token) != nil {
		return dborderowner.ErrUnavailable
	}
	expected, err := intent.policy(open)
	if err != nil {
		return err
	}
	path := cnpgNetworkPolicyPath + "/" + expected.Metadata.Name
	old, exists, err := k.read(ctx, token, path, intent)
	if err != nil {
		return err
	}
	if remove {
		if !exists {
			return nil
		}
		return k.remove(ctx, token, path, old.Metadata, intent)
	}
	if !exists && !open {
		return nil
	}
	if open {
		if err := k.requireGuard(ctx, token); err != nil {
			if exists && len(old.Spec.Ingress) != 0 {
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), k.timeout)
				defer cancel()
				if closeErr := k.apply(cleanup, intent, false, false); closeErr != nil {
					return closeErr
				}
			}
			return err
		}
	}
	if exists && (len(old.Spec.Ingress) != 0) == open {
		return nil
	}
	method, destination := http.MethodPost, cnpgNetworkPolicyPath
	if exists {
		expected.Metadata.UID, expected.Metadata.ResourceVersion = old.Metadata.UID, old.Metadata.ResourceVersion
		method, destination = http.MethodPut, path
	}
	body, err := json.Marshal(expected)
	if err != nil {
		return dborderowner.ErrInvalid
	}
	_, _, _ = k.exchange(ctx, token, method, destination+"?fieldValidation=Strict", body, cnpgNetworkObjectLimit)
	got, exists, err := k.read(ctx, token, path, intent)
	if err != nil || !exists || (len(got.Spec.Ingress) != 0) != open || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (k *cnpgNetworkKubernetes) remove(ctx context.Context, token, path string, meta cnpgMaterialGrantMeta, intent cnpgNetworkIntent) error {
	payload, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": map[string]string{
		"uid": meta.UID, "resourceVersion": meta.ResourceVersion,
	}})
	if err != nil {
		return dborderowner.ErrInvalid
	}
	_, _, _ = k.exchange(ctx, token, http.MethodDelete, path, payload, cnpgNetworkObjectLimit)
	if _, exists, err := k.read(ctx, token, path, intent); err != nil || exists {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (k *cnpgNetworkKubernetes) read(ctx context.Context, token, path string, intent cnpgNetworkIntent) (cnpgNetworkPolicyObject, bool, error) {
	var none cnpgNetworkPolicyObject
	raw, code, err := k.exchange(ctx, token, http.MethodGet, path, nil, cnpgNetworkObjectLimit)
	if err != nil {
		return none, false, err
	}
	if code == http.StatusNotFound {
		return none, false, nil
	}
	var object cnpgNetworkPolicyObject
	if code != http.StatusOK || json.Unmarshal(raw, &object) != nil || !cnpgNetworkPolicyMatches(object, intent) {
		return none, false, dborderowner.ErrDenied
	}
	return object, true, nil
}

func cnpgNetworkPolicyMatches(actual cnpgNetworkPolicyObject, intent cnpgNetworkIntent) bool {
	if !jwsv1.ValidJTI(actual.Metadata.UID) || !jwsv1.ValidID(actual.Metadata.ResourceVersion) ||
		actual.Metadata.ResourceVersion == "0" || actual.Metadata.Deletion != nil {
		return false
	}
	expected, err := intent.policy(len(actual.Spec.Ingress) != 0)
	if err != nil {
		return false
	}
	actual.Metadata.UID, actual.Metadata.ResourceVersion = "", ""
	if len(actual.Spec.Ingress) == 0 {
		actual.Spec.Ingress = nil
	}
	return reflect.DeepEqual(actual, expected)
}

func (k *cnpgNetworkKubernetes) list(ctx context.Context) ([]cnpgNetworkIntent, error) {
	token, err := k.credentials(ctx)
	if err != nil || validateCNPGProxyToken(token) != nil {
		return nil, dborderowner.ErrUnavailable
	}
	var intents []cnpgNetworkIntent
	options := url.Values{"labelSelector": {cnpgNetworkOwnerLabel + "=true"}, "limit": {"50"}}
	for {
		raw, code, err := k.exchange(ctx, token, http.MethodGet, cnpgNetworkPolicyPath+"?"+options.Encode(), nil, cnpgNetworkPageLimit)
		var page struct {
			APIVersion, Kind string
			Metadata         struct{ Continue string }
			Items            []cnpgNetworkPolicyObject
		}
		if err != nil || code != http.StatusOK || json.Unmarshal(raw, &page) != nil ||
			page.APIVersion != cnpgNetworkPolicyAPI || page.Kind != "NetworkPolicyList" || len(page.Items) > 50 {
			return nil, dborderowner.ErrUnavailable
		}
		for _, item := range page.Items {
			if !strings.HasPrefix(item.Metadata.Name, cnpgNetworkPolicyPrefix) {
				continue
			}
			var intent cnpgNetworkIntent
			if !decodeDatabaseOwnerPacket([]byte(item.Metadata.Annotations[cnpgNetworkIntentAnnotation]), &intent) ||
				intent.NamespaceUID != k.namespaceUID || !cnpgNetworkPolicyMatches(item, intent) {
				continue
			}
			intents = append(intents, intent)
		}
		next := page.Metadata.Continue
		if next == "" {
			return intents, nil
		}
		if len(next) > 4096 || next == options.Get("continue") {
			return nil, dborderowner.ErrUnavailable
		}
		options.Set("continue", next)
	}
}

func (k *cnpgNetworkKubernetes) requireGuard(ctx context.Context, token string) error {
	const base = "/apis/admissionregistration.k8s.io/v1/"
	for _, guard := range []struct{ resource, kind string }{
		{"validatingadmissionpolicies", "ValidatingAdmissionPolicy"},
		{"validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding"},
	} {
		raw, code, err := k.exchange(ctx, token, http.MethodGet, base+guard.resource+"/"+cnpgNetworkGuardName, nil, cnpgNetworkObjectLimit)
		var object cnpgMaterialGrantGuardObject
		if err != nil || code != http.StatusOK || json.Unmarshal(raw, &object) != nil ||
			object.APIVersion != cnpgMaterialGrantGuardVersion || object.Kind != guard.kind || object.Metadata.Name != cnpgNetworkGuardName ||
			object.Metadata.Generation != 1 || object.Metadata.Namespace != "" || object.Metadata.DeletionTimestamp != nil ||
			!jwsv1.ValidJTI(object.Metadata.UID) || !jwsv1.ValidID(object.Metadata.ResourceVersion) {
			return dborderowner.ErrDenied
		}
		if guard.kind == "ValidatingAdmissionPolicyBinding" {
			if string(object.Spec) != `{"policyName":"iori-cnpg-workload-ingress","validationActions":["Deny"]}` {
				return dborderowner.ErrDenied
			}
			continue
		}
		spec := strings.ReplaceAll(string(object.Spec), "'"+k.namespaceUID+"'", "'@NAMESPACE_UID@'")
		hash := sha256.Sum256([]byte(spec))
		if hex.EncodeToString(hash[:]) != cnpgNetworkGuardSpecSHA256 || object.Status.ObservedGeneration != 1 ||
			object.Status.TypeChecking == nil || len(object.Status.TypeChecking.ExpressionWarnings) != 0 {
			return dborderowner.ErrDenied
		}
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	nonce := "iori-cnpg-net-canary-" + id.String()
	body, err := json.Marshal(cnpgNetworkPolicyObject{APIVersion: cnpgNetworkPolicyAPI, Kind: "NetworkPolicy",
		Metadata: cnpgMaterialGrantMeta{Name: nonce, Namespace: cnpgNetworkPolicyNamespace},
		Spec: cnpgNetworkPolicySpec{PodSelector: cnpgNetworkSelector{MatchLabels: map[string]string{"iori.invalid/canary": "true"}},
			PolicyTypes: []string{"Ingress"}}})
	if err != nil {
		return dborderowner.ErrInvalid
	}
	raw, code, err := k.exchange(ctx, token, http.MethodPost, cnpgNetworkPolicyPath+"?dryRun=All&fieldManager="+nonce+"&fieldValidation=Strict", body, cnpgNetworkObjectLimit)
	var status struct {
		APIVersion, Kind, Reason, Message string
		Code                              int
	}
	if err != nil || code != http.StatusForbidden || json.Unmarshal(raw, &status) != nil || status.APIVersion != "v1" ||
		status.Kind != "Status" || status.Reason != "Forbidden" || status.Code != code ||
		!strings.Contains(status.Message, "ValidatingAdmissionPolicy 'iori-cnpg-workload-ingress' with binding 'iori-cnpg-workload-ingress'") ||
		!strings.HasSuffix(status.Message, "Iori CNPG workload ingress denied "+nonce) {
		return dborderowner.ErrDenied
	}
	return nil
}

func (k *cnpgNetworkKubernetes) exchange(ctx context.Context, token, method, path string, body []byte, limit int) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, method, k.origin+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, dborderowner.ErrInvalid
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Cache-Control", "no-store")
	if len(body) != 0 {
		request.Header.Set("Content-Type", "application/json")
		request.GetBody = nil
	}
	response, err := k.client.Do(request)
	if err != nil {
		return nil, 0, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > int64(limit) {
		return nil, 0, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(raw) > limit || ctx.Err() != nil {
		return nil, 0, dborderowner.ErrUnavailable
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return nil, 0, dborderowner.ErrUnavailable
	}
	return canonical, response.StatusCode, nil
}
