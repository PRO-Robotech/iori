// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	kubernetesCAFile = "/inputs/kubernetes/ca.crt"
	kubernetesToken  = "/inputs/kubernetes/token"
	kubernetesPath   = "/api/v1/namespaces/" + namespace + "/configmaps/" + publicationName
	kubernetesBudget = 5 * time.Second
)

type destination struct {
	client        *http.Client
	origin, token string
}

type destinationMap struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   destinationMeta   `json:"metadata"`
	Immutable  bool              `json:"immutable"`
	Data       map[string]string `json:"data"`
	BinaryData map[string]string `json:"binaryData"`
}

type destinationMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	UID               string            `json:"uid"`
	ResourceVersion   string            `json:"resourceVersion"`
	DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
	OwnerReferences   []json.RawMessage `json:"ownerReferences"`
	Annotations       map[string]string `json:"annotations"`
	Labels            map[string]string `json:"labels"`
}

func openDestination(endpoint string) (*destination, error) {
	token, err := readLocal(kubernetesToken, 32<<10)
	if err != nil {
		return nil, errors.New("could not read the carrier receipt Kubernetes credential")
	}
	defer clear(token)
	ca, err := readLocal(kubernetesCAFile, 64<<10)
	if err != nil {
		return nil, errors.New("could not read the carrier receipt Kubernetes CA")
	}
	credential := strings.TrimSpace(string(token))
	roots := x509.NewCertPool()
	if !projectedJWT.MatchString(credential) || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid carrier receipt Kubernetes trust material")
	}
	client := &http.Client{Timeout: kubernetesBudget, Transport: &http.Transport{
		DialContext:         (&net.Dialer{Timeout: kubernetesBudget}).DialContext,
		TLSHandshakeTimeout: kubernetesBudget, MaxResponseHeaderBytes: 16 << 10,
		DisableCompression: true,
		TLSClientConfig:    &tls.Config{RootCAs: roots, ServerName: "kubernetes.default.svc", MinVersion: tls.VersionTLS12},
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &destination{client: client, origin: "https://" + endpoint, token: credential}, nil
}

func (d *destination) read(ctx context.Context) (destinationMap, error) {
	var result destinationMap
	if err := d.request(ctx, http.MethodGet, nil, &result); err != nil {
		return result, err
	}
	meta := result.Metadata
	if result.APIVersion != "v1" || result.Kind != "ConfigMap" || meta.Namespace != namespace || meta.Name != publicationName ||
		meta.UID == "" || meta.ResourceVersion == "" || meta.DeletionTimestamp != nil || len(meta.OwnerReferences) != 0 || len(result.BinaryData) != 0 ||
		meta.Annotations["meta.helm.sh/release-name"] != "zot" || meta.Annotations["meta.helm.sh/release-namespace"] != namespace ||
		meta.Labels["app.kubernetes.io/managed-by"] != "Helm" {
		return destinationMap{}, errors.New("the carrier receipt ConfigMap is not owned by the installed publisher")
	}
	return result, nil
}

func (d *destination) seal(ctx context.Context, current destinationMap, data map[string]string) error {
	body, err := json.Marshal(struct {
		Metadata  map[string]string `json:"metadata"`
		Immutable bool              `json:"immutable"`
		Data      map[string]string `json:"data"`
	}{Metadata: map[string]string{"uid": current.Metadata.UID, "resourceVersion": current.Metadata.ResourceVersion}, Immutable: true, Data: data})
	if err != nil {
		return errors.New("could not encode the exact carrier receipt update")
	}
	return d.request(ctx, http.MethodPatch, body, nil)
}

func (d *destination) request(ctx context.Context, method string, data []byte, output *destinationMap) error {
	expected := d.origin + kubernetesPath
	r, err := http.NewRequestWithContext(ctx, method, expected, bytes.NewReader(data))
	if err != nil {
		return errors.New("could not build the exact carrier receipt Kubernetes request")
	}
	r.Header.Set("Authorization", "Bearer "+d.token)
	r.Header.Set("Accept", "application/json")
	if method == http.MethodPatch {
		r.Header.Set("Content-Type", "application/merge-patch+json")
	}
	reply, err := d.client.Do(r)
	if err != nil {
		return errors.New("the carrier receipt Kubernetes API is unavailable")
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK || reply.Request.URL.String() != expected {
		return errors.New("the pinned Kubernetes API rejected the carrier receipt request")
	}
	if output == nil {
		return ctx.Err()
	}
	media, _, err := mime.ParseMediaType(reply.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return errors.New("invalid carrier receipt Kubernetes response content type")
	}
	const maxReply = 96 << 10
	body, err := io.ReadAll(io.LimitReader(reply.Body, maxReply+1))
	if err != nil || len(body) > maxReply || json.Unmarshal(body, output) != nil {
		return errors.New("invalid bounded carrier receipt Kubernetes response")
	}
	return ctx.Err()
}
