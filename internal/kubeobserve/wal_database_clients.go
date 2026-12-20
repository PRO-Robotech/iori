// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"

	"github.com/gowebpki/jcs"
)

const (
	kindDatabaseClients        = "iori-postgres-clients"
	kindDatabaseClientsRelease = "iori"
	maxKindDatabasePolicyBytes = 16 << 10
	// The chart can install the API, controller, three proxy roles and two projection roles.
	maxKindDatabaseClients = 7
)

var (
	ErrDatabaseClientsClosed = errors.New("Kind PostgreSQL client policy is closed")
	ErrKindWALWithdrawn      = errors.New("original Kind WAL admission was withdrawn")
)

// KindDatabaseClientsConfig binds a Helm-owned NetworkPolicy to the original
// admission, its installed CNPG cluster, and the exact permitted Pod selectors.
type KindDatabaseClientsConfig struct {
	TemplateIdentity     string
	ClusterUID           string
	NodeName             string
	Admission            WALAdmissionConfig
	Closed               ClosedWALBootstrap
	IntakeIdentity       string
	ClusterName          string
	Clients              []map[string]string
	QualificationCapture bool
	MigrationIssuer      bool
}

// EnsureKindDatabaseClients verifies the published WAL and the same-release
// policy. Only the controller reconciles the ingress field, using the observed
// resourceVersion. An explicit withdrawal closes it even after a restart.
func EnsureKindDatabaseClients(ctx context.Context, cfg KindDatabaseClientsConfig, controller bool) error {
	c := cfg.Admission
	if !dnsLabel.MatchString(cfg.ClusterName) || !validKindDatabaseClientLabels(cfg.Clients) ||
		(cfg.QualificationCapture || cfg.MigrationIssuer) && (cfg.TemplateIdentity == "" || cfg.ClusterName != "iori-postgres" || c.Namespace != "prt-iori") {
		return ErrInvalidConfig
	}
	admissionErr := cfg.verifyPublished(ctx)
	withdrawn := errors.Is(admissionErr, ErrKindWALWithdrawn)
	if admissionErr != nil && !(controller && withdrawn) {
		return admissionErr
	}
	endpoint, client, err := newPinnedKubernetesClient(c.Origin, c.RootCAs, c.Credentials, c.Timeout)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	credential, err := readCredential(ctx, c.Credentials)
	if err != nil {
		return err
	}
	endpoint.Path = "/apis/" + genesisNetworkVersion + "/namespaces/" + c.Namespace + "/networkpolicies/" + kindDatabaseClients
	closedSpec, openSpec := cfg.policySpecs()
	readPolicy := func() (genesisObject, json.RawMessage, error) {
		raw, _, err := readKubernetesJSON(ctx, client, endpoint, credential, maxKindDatabasePolicyBytes)
		if err != nil {
			return genesisObject{}, nil, err
		}
		return cfg.decodePolicy(raw)
	}
	current, metadata, err := readPolicy()
	if err != nil {
		return err
	}
	desired, previous := openSpec, closedSpec
	if withdrawn {
		desired, previous = closedSpec, openSpec
	}
	if sameGenesisJSON(current.spec, string(desired)) {
		return admissionErr
	}
	if !sameGenesisJSON(current.spec, string(previous)) {
		return ErrInvalidResponse
	}
	if !controller {
		return ErrDatabaseClientsClosed
	}

	body, err := json.Marshal(walGenesisResource{
		APIVersion: genesisNetworkVersion,
		Kind:       "NetworkPolicy",
		Metadata:   metadata,
		Spec:       desired,
	})
	if err != nil || len(body) > maxKindDatabasePolicyBytes {
		return ErrInvalidResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return ErrInvalidConfig
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	client.CloseIdleConnections()
	// The response can be lost after the API server commits the update.
	// Read the exact durable result and never repeat a PUT from this attempt.
	if response, err := client.Do(req); err == nil {
		response.Body.Close()
	}
	result, _, err := readPolicy()
	if err != nil {
		return err
	}
	if result.uid != current.uid || result.version == current.version ||
		!maps.Equal(result.annotations, current.annotations) || !maps.Equal(result.labels, current.labels) ||
		!sameGenesisJSON(result.spec, string(desired)) {
		return ErrUnavailable
	}
	if withdrawn {
		return admissionErr
	}
	return cfg.verifyPublished(ctx)
}

func (c KindDatabaseClientsConfig) decodePolicy(raw []byte) (genesisObject, json.RawMessage, error) {
	if _, err := jcs.Transform(raw); err != nil {
		return genesisObject{}, nil, ErrInvalidResponse
	}
	policy, err := decodeGenesisObject(raw, genesisNetworkVersion, "NetworkPolicy", c.Admission.Namespace, kindDatabaseClients, false)
	if err != nil || policy.deleting != nil || len(policy.owners) != 0 ||
		policy.labels["app.kubernetes.io/managed-by"] != "Helm" ||
		policy.annotations["meta.helm.sh/release-name"] != kindDatabaseClientsRelease ||
		policy.annotations["meta.helm.sh/release-namespace"] != c.Admission.Namespace ||
		policy.annotations[genesisIntakeAnnotation] != c.policyIdentity() {
		return genesisObject{}, nil, ErrInvalidResponse
	}
	var metadata json.RawMessage
	if readObject(raw, map[string]any{"metadata": &metadata}) != nil {
		return genesisObject{}, nil, ErrInvalidResponse
	}
	return policy, metadata, nil
}

func (c KindDatabaseClientsConfig) policyIdentity() string {
	if c.TemplateIdentity != "" {
		return c.TemplateIdentity
	}
	return c.IntakeIdentity
}

func (c KindDatabaseClientsConfig) verifyPublished(ctx context.Context) error {
	if c.TemplateIdentity == "" {
		_, err := VerifyPublishedKindWALGenesis(ctx, c.Admission, c.Closed, c.IntakeIdentity)
		return err
	}
	placement, _, err := ReadPublishedKindWALPlacement(ctx, c.Admission, c.Closed, c.IntakeIdentity, c.TemplateIdentity)
	if err != nil {
		return err
	}
	if placement.Topology.ClusterName != c.ClusterName || placement.Topology.ClusterUID != c.ClusterUID ||
		placement.Placement.NodeName != c.NodeName {
		return ErrInvalidResponse
	}
	return nil
}

func validKindDatabaseClientLabels(clients []map[string]string) bool {
	// A unified database installation may add exactly one signer after
	// the ordinary client list. Do not admit an arbitrary eighth selector.
	ordinary := len(clients)
	if ordinary > 0 && maps.Equal(clients[ordinary-1], map[string]string{
		"app.kubernetes.io/name": "iori-openbao-binding-lease", "app.kubernetes.io/instance": "iori",
	}) {
		ordinary--
	}
	if ordinary == 0 || ordinary > maxKindDatabaseClients ||
		!maps.Equal(clients[0], map[string]string{"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}) {
		return false
	}
	for i, labels := range clients {
		if labels["app.kubernetes.io/name"] == "iori-openbao-binding-lease" && i != ordinary {
			return false
		}
		if _, ok := equalitySelector(labels); !ok {
			return false
		}
		for _, prior := range clients[:i] {
			if maps.Equal(labels, prior) {
				return false
			}
		}
	}
	return true
}

func (c KindDatabaseClientsConfig) policySpecs() (closed, open json.RawMessage) {
	selector := func(labels map[string]string) map[string]any {
		return map[string]any{"matchLabels": labels}
	}
	spec := map[string]any{
		"podSelector": selector(map[string]string{"cnpg.io/cluster": c.ClusterName}),
		"policyTypes": []string{"Ingress"},
	}
	// Kubernetes omits the optional empty ingress list when serializing a
	// stored NetworkPolicy. A closed policy has the exact omitted wire shape.
	closed, _ = json.Marshal(spec)
	from := make([]map[string]any, 0, len(c.Clients))
	for _, labels := range c.Clients {
		from = append(from, map[string]any{"podSelector": selector(labels)})
	}
	if c.QualificationCapture {
		from = append(from, map[string]any{
			"namespaceSelector": selector(map[string]string{"kubernetes.io/metadata.name": "prt-cnpg"}),
			"podSelector":       selector(map[string]string{"app.kubernetes.io/name": "iori-cnpg-qualification-capture", "app.kubernetes.io/instance": "cnpg"}),
		})
	}
	if c.MigrationIssuer {
		from = append(from, map[string]any{
			"namespaceSelector": selector(map[string]string{"kubernetes.io/metadata.name": "prt-openbao"}),
			"podSelector":       selector(map[string]string{"app.kubernetes.io/name": "openbao-platform-controller", "app.kubernetes.io/instance": "openbao-platform-controller"}),
		})
	}
	spec["ingress"] = []map[string]any{{
		"from":  from,
		"ports": []map[string]any{{"port": 5432, "protocol": "TCP"}},
	}}
	open, _ = json.Marshal(spec)
	return closed, open
}
