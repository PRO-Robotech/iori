// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gowebpki/jcs"
)

const (
	tokenPath        = "/var/run/iori/kind-identity/kubernetes/token"
	caPath           = "/var/run/iori/kind-identity/kubernetes/ca.crt"
	kubernetesServer = "kubernetes.default.svc"
	kanameRelease    = "kaname"
	releaseOwner     = "meta.helm.sh/release-name"
	maxJSON          = 64 << 10
	apiTimeout       = 5 * time.Second
)

type kubernetesAPI struct {
	client         *http.Client
	origin         url.URL
	token          string
	projectedToken func() (string, error)
}

var errKubernetesNotFound = errors.New("the pinned Kubernetes API resource was not found")

const federationConfigPath = ConfigMapPath + "-config"

// ReconcileKanameFederation observes the Kaname release when it exists. The
// caller supplies its own independently pinned apiserver endpoint. Nothing
// read from a consumer ConfigMap can redirect the platform token.
func ReconcileKanameFederation(ctx context.Context, kubernetesOrigin string) error {
	api, err := openPlatformAPIOrigin(kubernetesOrigin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	return api.reconcileFederation(ctx, api.origin.Host)
}

func (api *kubernetesAPI) reconcileFederation(ctx context.Context, authority string) error {
	active, err := api.consumerCANamespaceActive(ctx, Namespace)
	if err != nil || !active {
		return err
	}
	cfg, uid, err := api.federationSelection(ctx, authority)
	if err != nil {
		return err
	}
	if err := api.publish(ctx, cfg); err != nil {
		return err
	}
	confirmed, current, err := api.federationSelection(ctx, authority)
	if err != nil || current != uid || confirmed != cfg {
		return errors.New("Kaname federation inputs changed during reconciliation")
	}
	return nil
}

func (api *kubernetesAPI) federationSelection(ctx context.Context, authority string) (Config, string, error) {
	var source publishedConfigMap
	if err := api.get(ctx, federationConfigPath, &source); err != nil {
		return Config{}, "", err
	}
	meta := source.Metadata
	raw := []byte(source.Data["config.json"])
	if source.APIVersion != "v1" || source.Kind != "ConfigMap" || meta.Name != ConfigMapName+"-config" ||
		meta.Namespace != Namespace || meta.UID == "" || meta.ResourceVersion == "" || meta.DeletionTimestamp != nil ||
		len(meta.OwnerReferences) != 0 || meta.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		meta.Annotations[releaseOwner] != kanameRelease || meta.Annotations["meta.helm.sh/release-namespace"] != Namespace ||
		!source.Immutable || len(source.BinaryData) != 0 || len(source.Data) != 1 || len(raw) == 0 || len(raw) > 4096 {
		return Config{}, "", errors.New("invalid Kaname federation release configuration")
	}
	var cfg Config
	canonical, err := jcs.Transform(raw)
	if err != nil || json.Unmarshal(canonical, &cfg) != nil || cfg.validate() != nil || cfg.apiAuthority() != authority {
		return Config{}, "", errors.New("unexpected Kaname federation configuration or API endpoint")
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return Config{}, "", errors.New("invalid Kaname federation selection")
	}
	expected, err := jcs.Transform(encoded)
	if err != nil || !bytes.Equal(canonical, expected) {
		return Config{}, "", errors.New("unexpected fields in the Kaname federation selection")
	}
	return cfg, meta.UID, nil
}

func openAPI(serviceIP string) (*kubernetesAPI, error) {
	return openAPIAddress(net.JoinHostPort(serviceIP, "443"))
}

// openAPIAddress uses the short-lived ServiceAccount credential projected for the calling Pod.
func openAPIAddress(authority string) (*kubernetesAPI, error) {
	token, err := readKindIdentityToken()
	if err != nil {
		return nil, err
	}
	api, err := openAPITransport(authority)
	if err != nil {
		return nil, err
	}
	api.token = token
	return api, nil
}

func readKindIdentityToken() (string, error) {
	bearer, err := readProjected(tokenPath)
	if err != nil {
		return "", errors.New("could not read the Kind identity ServiceAccount token")
	}
	defer clear(bearer)
	token := strings.TrimSpace(string(bearer))
	if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r < '!' || r > '~' }) {
		return "", errors.New("invalid projected Kind identity ServiceAccount token")
	}
	return token, nil
}

func openAPITransport(authority string) (*kubernetesAPI, error) {
	ca, err := readProjected(caPath)
	if err != nil {
		return nil, errors.New("could not read the Kind identity Kubernetes CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid Kind identity Kubernetes CA")
	}
	origin := url.URL{Scheme: "https", Host: authority}
	client := newAPIClient(roots, kubernetesServer)
	return &kubernetesAPI{client: client, origin: origin}, nil
}

func readProjected(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, maxJSON+1))
	if err != nil || len(body) > maxJSON || len(body) == 0 {
		return nil, errors.New("invalid projected file")
	}
	return body, nil
}

func newAPIClient(roots *x509.CertPool, serverName string) *http.Client {
	return &http.Client{
		Timeout: apiTimeout,
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: apiTimeout}).DialContext,
			TLSClientConfig:     &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: apiTimeout, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type publishedConfigMap struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   configMetadata    `json:"metadata"`
	Immutable  bool              `json:"immutable,omitempty"`
	Data       map[string]string `json:"data,omitempty"`
	BinaryData map[string]string `json:"binaryData,omitempty"`
}

type configMetadata struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	UID               string            `json:"uid"`
	ResourceVersion   string            `json:"resourceVersion"`
	DeletionTimestamp *time.Time        `json:"deletionTimestamp,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	OwnerReferences   []json.RawMessage `json:"ownerReferences,omitempty"`
}

func (api *kubernetesAPI) readDestination(ctx context.Context) (publishedConfigMap, error) {
	var result publishedConfigMap
	if err := api.get(ctx, ConfigMapPath, &result); err != nil {
		return result, err
	}
	meta := result.Metadata
	owner := meta.Annotations[releaseOwner]
	if result.APIVersion != "v1" || result.Kind != "ConfigMap" || meta.Namespace != Namespace || meta.Name != ConfigMapName ||
		meta.UID == "" || meta.ResourceVersion == "" || meta.DeletionTimestamp != nil || len(result.BinaryData) != 0 ||
		len(meta.OwnerReferences) != 0 || owner != kanameRelease ||
		meta.Annotations["meta.helm.sh/release-namespace"] != Namespace ||
		meta.Labels["app.kubernetes.io/managed-by"] != "Helm" {
		return publishedConfigMap{}, errors.New("invalid Kind identity publication ConfigMap")
	}
	return result, nil
}

func (api *kubernetesAPI) publish(ctx context.Context, cfg Config) error {
	identity, err := api.observeIdentity(ctx, cfg)
	if err != nil {
		return err
	}
	current, err := api.readDestination(ctx)
	if err != nil {
		return err
	}
	if current.Immutable {
		if identity.matches(current.Data, cfg.Federation, time.Now()) {
			return nil
		}
		return errors.New("the sealed Kind federation intent differs from the live issuer or installation selection")
	}
	if len(current.Data) != 0 {
		return errors.New("the mutable Kind identity ConfigMap must have no data before publication")
	}
	data, err := identity.initialData(cfg.Federation, time.Now())
	if err != nil {
		return err
	}

	payload, err := json.Marshal(struct {
		Metadata  map[string]string `json:"metadata"`
		Immutable bool              `json:"immutable"`
		Data      map[string]string `json:"data"`
	}{Metadata: map[string]string{"uid": current.Metadata.UID, "resourceVersion": current.Metadata.ResourceVersion}, Immutable: true, Data: data})
	if err != nil {
		return errors.New("could not prepare the Kind identity ConfigMap update")
	}
	// Confirm through a fresh read even if the update response was lost, or a
	// concurrent attempt won the same compare-and-swap.
	writeErr := api.request(ctx, http.MethodPatch, ConfigMapPath, payload, nil)
	saved, err := api.readDestination(ctx)
	if err != nil || saved.Metadata.UID != current.Metadata.UID || !saved.Immutable ||
		saved.Metadata.Annotations[releaseOwner] != current.Metadata.Annotations[releaseOwner] ||
		!identity.matches(saved.Data, cfg.Federation, time.Now()) {
		return errors.Join(errors.New("could not confirm the sealed Kind identity ConfigMap"), writeErr, err)
	}
	return nil
}

func (api *kubernetesAPI) get(ctx context.Context, path string, output any) error {
	return api.request(ctx, http.MethodGet, path, nil, output)
}

func (api *kubernetesAPI) request(ctx context.Context, method, path string, payload []byte, output any) error {
	endpoint := api.origin
	endpoint.Path = path
	contentType := ""
	switch method {
	case http.MethodPatch:
		contentType = "application/merge-patch+json"
	case http.MethodPost, http.MethodDelete:
		contentType = "application/json"
	}
	expectedStatus := http.StatusOK
	if method == http.MethodPost {
		expectedStatus = http.StatusCreated
	}
	_, err := api.requestAt(ctx, method, endpoint, contentType, expectedStatus, payload, output)
	return err
}

func (api *kubernetesAPI) requestAt(ctx context.Context, method string, endpoint url.URL, contentType string,
	expectedStatus int, payload []byte, output any,
) (int, error) {
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return 0, errors.New("could not build the pinned Kubernetes API request")
	}
	token := api.token
	if api.projectedToken != nil {
		token, err = api.projectedToken()
		if err != nil {
			return 0, err
		}
	}
	path := endpoint.Path
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	if method == http.MethodGet && path == jwksPath {
		request.Header.Set("Accept", "application/jwk-set+json, application/json")
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := api.client.Do(request)
	if err != nil {
		return 0, errors.New("the pinned Kubernetes API is unavailable")
	}
	defer response.Body.Close()
	status := response.StatusCode
	if response.Request.URL.String() != endpoint.String() {
		return status, errors.New("the pinned Kubernetes API rejected the Kind identity request")
	}
	if method == http.MethodGet && path == vaultAuthorizationReceiptPath &&
		status == http.StatusForbidden && isAuthorizationReceiptBindingPending(response) {
		return status, errAuthorizationReceiptBindingPending
	}
	if status == http.StatusNotFound && method == http.MethodGet {
		return status, errKubernetesNotFound
	}
	if status != expectedStatus && !(method == http.MethodDelete && status == http.StatusAccepted) {
		operation := "resource"
		switch path {
		case discoveryPath:
			operation = "issuer discovery"
		case jwksPath:
			operation = "JWKS"
		case ConfigMapPath:
			operation = "identity publication"
		}
		return status, fmt.Errorf("the pinned Kubernetes API rejected %s %s (HTTP %d)", operation, method, status)
	}
	if output == nil {
		return status, nil
	}
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || (media != "application/json" && (path != jwksPath || media != "application/jwk-set+json")) {
		return status, errors.New("invalid Kubernetes API response content type")
	}
	limit := maxJSON
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit+1)))
	defer clear(raw)
	if err != nil || len(raw) > limit {
		return status, errors.New("invalid bounded Kubernetes API JSON")
	}
	if method == http.MethodGet && (path == vaultAuthorizationReceiptPath || path == ConfigMapPath ||
		path == federationConfigPath || path == discoveryPath || path == jwksPath ||
		strings.HasPrefix(path, kanameConfigPath) || path == kanameDeploymentPath || path == kanameClusterPath) {
		if _, err := jcs.Transform(raw); err != nil {
			return status, errors.New("invalid bounded Kubernetes API JSON")
		}
	}
	if json.Unmarshal(raw, output) != nil {
		return status, errors.New("invalid bounded Kubernetes API JSON")
	}
	return status, ctx.Err()
}
