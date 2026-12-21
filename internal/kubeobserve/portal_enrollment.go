// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

const (
	portalReady         = "iori.pro-robotech.io/portal-client-ready"
	portalInstallID     = "iori.pro-robotech.io/installation-id"
	portalName          = "iori.pro-robotech.io/portal-client-name"
	portalIssuer        = "iori.pro-robotech.io/kaname-issuer"
	portalAudience      = "iori.pro-robotech.io/kaname-audience"
	portalCallback      = "iori.pro-robotech.io/portal-oauth-callback"
	portalAttempt       = "iori.pro-robotech.io/portal-enrollment-attempt"
	portalResourceID    = "iori.pro-robotech.io/portal-client-resource-id"
	portalClientIDKey   = "client-id"
	portalSecretKey     = "oauth-client-secret"
	portalSecretMaxSize = 64 << 10
)

var portalAttemptPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type PortalClientRegistrar interface {
	Create(context.Context, kanameauthority.InteractiveClientSpec) (kanameauthority.InteractiveClientCredentials, error)
	Verify(context.Context, kanameauthority.InteractiveClientSpec, string, string) error
}

type PortalEnrollmentConfig struct {
	KubernetesOrigin string
	RootCAs          *x509.CertPool
	Credential       CredentialProvider
	RequestTimeout   time.Duration
	Namespace        string
	SecretName       string
	ReleaseName      string
	InstallationID   string
	ClientName       string
	Issuer           string
	Audience         string
	PortalOrigin     string
}

type portalEnrollment struct {
	cfg      PortalEnrollmentConfig
	endpoint url.URL
	http     *http.Client
	callback string
}

type portalEnrollmentSecret struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Type       string            `json:"type"`
	Metadata   json.RawMessage   `json:"metadata"`
	Immutable  bool              `json:"immutable,omitempty"`
	Data       map[string][]byte `json:"data,omitempty"`
}

type portalEnrollmentMetadata struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	UID               string            `json:"uid"`
	ResourceVersion   ResourceVersion   `json:"resourceVersion"`
	DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
	Labels            map[string]string `json:"labels"`
	Annotations       map[string]string `json:"annotations"`
	OwnerReferences   []json.RawMessage `json:"ownerReferences,omitempty"`
}

// EnrollPortalClient claims one precreated Secret before calling Kaname. A
// pending claim survives both a lost Kaname response and a crashed installer.
// A subsequent installer either verifies an existing ready client or stops at
// the pending claim without issuing a second Create. Only a confirmed receipt
// returns the public OAuth client ID.
func EnrollPortalClient(ctx context.Context, cfg PortalEnrollmentConfig, registrar PortalClientRegistrar) (string, error) {
	if registrar == nil {
		return "", ErrInvalidConfig
	}
	enrollment, err := openPortalEnrollment(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer enrollment.http.CloseIdleConnections()
	return enrollment.install(ctx, registrar)
}

// ReadPortalEnrollmentClientID accepts only a sealed delivery receipt from the
// configured Helm release. A pristine Secret still needs native enrollment.
func ReadPortalEnrollmentClientID(ctx context.Context, cfg PortalEnrollmentConfig) (string, error) {
	if !nameform.OK(cfg.ReleaseName) {
		return "", ErrInvalidConfig
	}
	enrollment, err := openPortalEnrollment(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer enrollment.http.CloseIdleConnections()
	secret, metadata, err := enrollment.read(ctx)
	if err != nil {
		return "", errors.New("cannot read the exact portal client Secret")
	}
	defer clear(secret.Data[portalSecretKey])
	if secret.Immutable {
		return readyPortalClientID(secret, metadata)
	}
	if !pristinePortalEnrollment(secret, metadata) {
		return "", errors.New("portal client enrollment requires recovery of its previous attempt")
	}
	return "", nil
}

func openPortalEnrollment(ctx context.Context, cfg PortalEnrollmentConfig) (portalEnrollment, error) {
	issuer, issuerErr := ioriclient.NormalizeOrigin(cfg.Issuer)
	origin, originErr := ioriclient.NormalizeOrigin(cfg.PortalOrigin)
	if ctx == nil || !nameform.OK(cfg.Namespace) || !dnsSubdomain(cfg.SecretName) ||
		(cfg.ReleaseName != "" && !nameform.OK(cfg.ReleaseName)) ||
		!nameform.OK(cfg.InstallationID) || !nameform.OK(cfg.ClientName) ||
		issuerErr != nil || issuer != cfg.Issuer || originErr != nil || origin != cfg.PortalOrigin ||
		cfg.Audience == "" || len(cfg.Audience) > 512 {
		return portalEnrollment{}, ErrInvalidConfig
	}
	endpoint, client, err := newPinnedKubernetesClient(cfg.KubernetesOrigin, cfg.RootCAs, cfg.Credential, cfg.RequestTimeout)
	if err != nil {
		return portalEnrollment{}, err
	}
	endpoint.Path = "/api/v1/namespaces/" + cfg.Namespace + "/secrets/" + cfg.SecretName
	return portalEnrollment{cfg: cfg, endpoint: endpoint, http: client, callback: origin + "/cli/v1/oauth/callback"}, nil
}

func readyPortalClientID(secret portalEnrollmentSecret, metadata portalEnrollmentMetadata) (string, error) {
	if !secret.Immutable || !portalAttemptPattern.MatchString(metadata.Annotations[portalAttempt]) || metadata.Labels[portalReady] != "true" ||
		!kanameauthority.ValidInteractiveClientID(metadata.Annotations[portalResourceID]) || !validPortalClientData(secret.Data) {
		return "", errors.New("portal client Secret has an invalid ready receipt")
	}
	return string(secret.Data[portalClientIDKey]), nil
}

func pristinePortalEnrollment(secret portalEnrollmentSecret, metadata portalEnrollmentMetadata) bool {
	return !secret.Immutable && metadata.Labels[portalReady] == "" && metadata.Annotations[portalAttempt] == "" &&
		metadata.Annotations[portalResourceID] == "" && len(secret.Data) == 0
}

func (p portalEnrollment) install(ctx context.Context, registrar PortalClientRegistrar) (string, error) {
	secret, metadata, err := p.read(ctx)
	if err != nil {
		return "", errors.New("cannot read the exact portal client Secret")
	}
	defer clear(secret.Data[portalSecretKey])
	if secret.Immutable {
		clientID, err := readyPortalClientID(secret, metadata)
		if err != nil {
			return "", err
		}
		if registrar.Verify(ctx, p.spec(metadata.UID, metadata.Annotations[portalAttempt]), metadata.Annotations[portalResourceID], clientID) != nil {
			return "", errors.New("cannot verify the installed Kaname portal client")
		}
		return clientID, nil
	}
	if !pristinePortalEnrollment(secret, metadata) {
		return "", errors.New("portal client enrollment requires recovery of its previous attempt")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", errors.New("cannot identify the portal client enrollment attempt")
	}
	attempt := hex.EncodeToString(nonce[:])
	metadata.Annotations[portalAttempt] = attempt
	if err := p.update(ctx, secret, metadata); err != nil {
		return "", errors.New("cannot claim the portal client Secret")
	}
	claimed, current, err := p.read(ctx)
	if err != nil || claimed.Immutable || len(claimed.Data) != 0 || current.UID != metadata.UID ||
		current.ResourceVersion == metadata.ResourceVersion || current.Annotations[portalAttempt] != attempt ||
		current.Annotations[portalResourceID] != "" || current.Labels[portalReady] != "" {
		return "", errors.New("claim of the portal client Secret could not be confirmed")
	}

	result, err := registrar.Create(ctx, p.spec(current.UID, attempt))
	defer clear(result.ClientSecret)
	if err != nil {
		var detail string
		if code, ok := kanameauthority.InteractiveClientCreateStatus(err); ok {
			detail = fmt.Sprintf(" (Create RPC %s)", code)
		}
		if errors.Is(err, kanameauthority.ErrInteractiveClientNotCreated) {
			delete(current.Annotations, portalAttempt)
			if p.update(ctx, claimed, current) == nil {
				released, receipt, readErr := p.read(ctx)
				clear(released.Data[portalSecretKey])
				if readErr == nil && pristinePortalEnrollment(released, receipt) &&
					receipt.UID == current.UID && receipt.ResourceVersion != current.ResourceVersion {
					return "", fmt.Errorf("Kaname portal client creation did not occur%s; the claim was released", detail)
				}
			}
			return "", fmt.Errorf("Kaname portal client creation did not occur%s; claim release could not be confirmed", detail)
		}
		return "", fmt.Errorf("Kaname portal client creation is unconfirmed%s and requires recovery", detail)
	}
	claimed.Data = map[string][]byte{portalClientIDKey: []byte(result.ClientID), portalSecretKey: result.ClientSecret}
	if !kanameauthority.ValidInteractiveClientID(result.ID) || !validPortalClientData(claimed.Data) {
		return "", errors.New("Kaname returned an invalid portal client receipt")
	}
	claimed.Immutable = true
	current.Labels[portalReady] = "true"
	current.Annotations[portalResourceID] = result.ID
	if err := p.update(ctx, claimed, current); err != nil {
		return "", errors.New("Kaname portal client Secret publication is unconfirmed")
	}
	written, receipt, err := p.read(ctx)
	defer clear(written.Data[portalSecretKey])
	if err != nil || !written.Immutable || receipt.UID != current.UID ||
		receipt.ResourceVersion == current.ResourceVersion || receipt.Labels[portalReady] != "true" ||
		receipt.Annotations[portalAttempt] != attempt || receipt.Annotations[portalResourceID] != result.ID ||
		!validPortalClientData(written.Data) || !bytes.Equal(written.Data[portalSecretKey], result.ClientSecret) ||
		string(written.Data[portalClientIDKey]) != result.ClientID {
		return "", errors.New("Kaname portal client Secret publication could not be confirmed")
	}
	return result.ClientID, nil
}

func (p portalEnrollment) spec(secretUID, attempt string) kanameauthority.InteractiveClientSpec {
	return kanameauthority.InteractiveClientSpec{
		Name: p.cfg.ClientName, RedirectURI: p.callback, Audience: p.cfg.Audience,
		Labels: map[string]string{
			"iori-installation": p.cfg.InstallationID, "iori-secret-uid": secretUID, "iori-enrollment-attempt": attempt,
		},
	}
}

func validPortalClientData(data map[string][]byte) bool {
	return len(data) == 2 && kanameauthority.ValidInteractiveOAuthClientID(string(data[portalClientIDKey])) &&
		kanameauthority.ValidInteractiveClientSecret(string(data[portalSecretKey]))
}

func (p portalEnrollment) read(ctx context.Context) (portalEnrollmentSecret, portalEnrollmentMetadata, error) {
	var secret portalEnrollmentSecret
	var metadata portalEnrollmentMetadata
	ctx, cancel := context.WithTimeout(ctx, p.cfg.RequestTimeout)
	defer cancel()
	credential, err := readCredential(ctx, p.cfg.Credential)
	if err != nil {
		return secret, metadata, err
	}
	raw, _, err := readKubernetesJSON(ctx, p.http, p.endpoint, credential, portalSecretMaxSize)
	if err != nil {
		return secret, metadata, err
	}
	defer clear(raw)
	canonical, err := jcs.Transform(raw)
	clear(canonical)
	if err != nil || json.Unmarshal(raw, &secret) != nil || json.Unmarshal(secret.Metadata, &metadata) != nil ||
		secret.APIVersion != "v1" || secret.Kind != "Secret" || secret.Type != "Opaque" ||
		metadata.Name != p.cfg.SecretName || metadata.Namespace != p.cfg.Namespace || metadata.DeletionTimestamp != nil ||
		!labelName.MatchString(metadata.UID) || !validVersion(metadata.ResourceVersion) ||
		metadata.Labels[portalInstallID] != p.cfg.InstallationID || metadata.Annotations[portalName] != p.cfg.ClientName ||
		metadata.Annotations[portalIssuer] != p.cfg.Issuer || metadata.Annotations[portalAudience] != p.cfg.Audience ||
		metadata.Annotations[portalCallback] != p.callback {
		return portalEnrollmentSecret{}, portalEnrollmentMetadata{}, ErrInvalidResponse
	}
	if p.cfg.ReleaseName != "" && (metadata.Annotations["meta.helm.sh/release-name"] != p.cfg.ReleaseName ||
		metadata.Annotations["meta.helm.sh/release-namespace"] != p.cfg.Namespace || metadata.Labels["app.kubernetes.io/managed-by"] != "Helm") {
		return portalEnrollmentSecret{}, portalEnrollmentMetadata{}, ErrInvalidResponse
	}
	return secret, metadata, nil
}

func (p portalEnrollment) update(ctx context.Context, secret portalEnrollmentSecret, metadata portalEnrollmentMetadata) error {
	var stored map[string]json.RawMessage
	if json.Unmarshal(secret.Metadata, &stored) != nil || stored == nil {
		return ErrInvalidResponse
	}
	labels, err := json.Marshal(metadata.Labels)
	if err != nil {
		return ErrInvalidResponse
	}
	annotations, err := json.Marshal(metadata.Annotations)
	if err != nil {
		return ErrInvalidResponse
	}
	stored["labels"], stored["annotations"] = labels, annotations
	secret.Metadata, err = json.Marshal(stored)
	if err != nil {
		return ErrInvalidResponse
	}
	body, err := json.Marshal(secret)
	if err != nil || len(body) > portalSecretMaxSize {
		return ErrInvalidResponse
	}
	defer clear(body)
	ctx, cancel := context.WithTimeout(ctx, p.cfg.RequestTimeout)
	defer cancel()
	credential, err := readCredential(ctx, p.cfg.Credential)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, p.endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return ErrInvalidConfig
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Content-Type", "application/json")
	p.http.CloseIdleConnections()
	resp, err := p.http.Do(req)
	if err != nil {
		// The caller confirms a lost response with an exact fresh read.
		return nil
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode >= 500 {
		return nil
	}
	return ErrUnavailable
}
