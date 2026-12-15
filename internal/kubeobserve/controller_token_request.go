// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const controllerAssertionSeconds = 600

var controllerAssertionJWT = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// ControllerTokenRequestConfig pins one control-plane Pod's identity and the
// ordinary Kubernetes endpoint allowed to issue its Kaname assertion.
type ControllerTokenRequestConfig struct {
	Config
	ServiceAccount string
	PodName        string
	PodUID         string
	Issuer         string
	Audience       string
}

type ControllerTokenIssuer struct {
	endpoint url.URL
	client   *http.Client
	config   ControllerTokenRequestConfig
	spec     controllerTokenSpec
}

type controllerTokenSpec struct {
	Audiences         []string            `json:"audiences"`
	ExpirationSeconds int                 `json:"expirationSeconds"`
	BoundObjectRef    controllerTokenBind `json:"boundObjectRef"`
}

type controllerTokenBind struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
}

type controllerTokenRequest struct {
	APIVersion string              `json:"apiVersion"`
	Kind       string              `json:"kind"`
	Spec       controllerTokenSpec `json:"spec"`
}

func NewControllerTokenIssuer(cfg ControllerTokenRequestConfig) (*ControllerTokenIssuer, error) {
	issuer, issuerErr := ioriclient.NormalizeOrigin(cfg.Issuer)
	audience, audienceErr := ioriclient.NormalizeOrigin(cfg.Audience)
	if issuerErr != nil || issuer != cfg.Issuer || audienceErr != nil || audience != cfg.Audience || audience == issuer ||
		!dnsSubdomain(cfg.ServiceAccount) || !dnsSubdomain(cfg.PodName) || !jwsv1.ValidJTI(cfg.PodUID) {
		return nil, ErrInvalidConfig
	}
	endpoint, client, err := newKubernetesClient(cfg.Config)
	if err != nil {
		return nil, err
	}
	endpoint.Path = "/api/v1/namespaces/" + cfg.Namespace + "/serviceaccounts/" + cfg.ServiceAccount + "/token"
	return &ControllerTokenIssuer{
		endpoint: endpoint, client: client, config: cfg,
		spec: controllerTokenSpec{Audiences: []string{cfg.Audience}, ExpirationSeconds: controllerAssertionSeconds,
			BoundObjectRef: controllerTokenBind{APIVersion: "v1", Kind: "Pod", Name: cfg.PodName, UID: cfg.PodUID}},
	}, nil
}

func (c *ControllerTokenIssuer) Close() { c.client.CloseIdleConnections() }

// Issue obtains a fresh Pod-bound assertion for one federated exchange.
// The Kubernetes bearer remains confined to the installed Kubernetes origin.
func (c *ControllerTokenIssuer) Issue(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.config.Timeout)
	defer cancel()
	credential, err := c.config.Credentials(ctx)
	if err != nil || !visibleASCII(credential, maxCredentialSize) || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	requestBody, err := json.Marshal(controllerTokenRequest{APIVersion: "authentication.k8s.io/v1", Kind: "TokenRequest", Spec: c.spec})
	if err != nil {
		return nil, ErrInvalidConfig
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint.String(), bytes.NewReader(requestBody))
	if err != nil {
		return nil, ErrUnavailable
	}
	request.GetBody = nil
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cache-Control", "no-store")

	response, err := c.client.Do(request)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusCreated || err != nil || media != "application/json" {
		return nil, ErrUnavailable
	}
	const maxReply = 32 << 10
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReply+1))
	defer clear(raw)
	if err != nil || len(raw) > maxReply || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return c.assertion(raw, time.Now().UTC())
}

func (c *ControllerTokenIssuer) assertion(raw []byte, now time.Time) ([]byte, error) {
	var version, kind, token string
	var spec, status json.RawMessage
	var expires time.Time
	if readObject(raw, map[string]any{"apiVersion": &version, "kind": &kind, "spec": &spec, "status": &status}) != nil ||
		version != "authentication.k8s.io/v1" || kind != "TokenRequest" ||
		readObject(status, map[string]any{"token": &token, "expirationTimestamp": &expires}) != nil ||
		!expires.After(now) || expires.After(now.Add(controllerAssertionSeconds*time.Second+30*time.Second)) ||
		len(token) > maxCredentialSize || !controllerAssertionJWT.MatchString(token) {
		return nil, ErrInvalidResponse
	}
	var audiences []string
	var lifetime int
	var bound json.RawMessage
	var pod controllerTokenBind
	if readObject(spec, map[string]any{"audiences": &audiences, "expirationSeconds": &lifetime, "boundObjectRef": &bound}) != nil ||
		len(audiences) != 1 || audiences[0] != c.config.Audience || lifetime != controllerAssertionSeconds ||
		readObject(bound, map[string]any{"apiVersion": &pod.APIVersion, "kind": &pod.Kind, "name": &pod.Name, "uid": &pod.UID}) != nil ||
		pod != c.spec.BoundObjectRef {
		return nil, ErrInvalidResponse
	}
	if !c.matchesClaims(token, expires, now) {
		return nil, ErrInvalidResponse
	}
	return []byte(token), nil
}

func (c *ControllerTokenIssuer) matchesClaims(token string, expires, now time.Time) bool {
	_, payload, _ := strings.Cut(token, ".")
	payload, _, _ = strings.Cut(payload, ".")
	claims, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	defer clear(claims)
	var issuer, subject, jti string
	var audiences []string
	var issuedAt, expiresAt int64
	var binding, nativePod, nativeSA json.RawMessage
	var namespace, podName, podUID, accountName string
	expectedSubject := "system:serviceaccount:" + c.config.Namespace + ":" + c.config.ServiceAccount
	return err == nil &&
		readObject(claims, map[string]any{"iss": &issuer, "sub": &subject, "aud": &audiences, "jti": &jti,
			"iat": &issuedAt, "exp": &expiresAt, "kubernetes.io": &binding}) == nil &&
		issuer == c.config.Issuer && subject == expectedSubject &&
		len(audiences) == 1 && audiences[0] == c.config.Audience && jwsv1.ValidJTI(jti) &&
		issuedAt >= now.Add(-30*time.Second).Unix() && issuedAt <= now.Add(30*time.Second).Unix() &&
		// Kubernetes computes the projected expiry before it signs the JWT.
		expiresAt >= expires.Unix() && expiresAt-issuedAt == controllerAssertionSeconds &&
		readObject(binding, map[string]any{"namespace": &namespace, "pod": &nativePod, "serviceaccount": &nativeSA}) == nil &&
		readObject(nativePod, map[string]any{"name": &podName, "uid": &podUID}) == nil &&
		readObject(nativeSA, map[string]any{"name": &accountName}) == nil &&
		namespace == c.config.Namespace && podName == c.config.PodName && podUID == c.config.PodUID && accountName == c.config.ServiceAccount
}
