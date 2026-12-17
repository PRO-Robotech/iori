// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	portalPurpose      = "iori.pro-robotech.io/portal-enrollment-purpose"
	receiptAttemptKey  = "attempt"
	receiptBindingKey  = "binding"
	receiptResourceKey = "resource-id"
)

type OpenBaoPortalEnrollmentConfig struct {
	PortalEnrollmentConfig
	ReceiptName string
	Purpose     platformsecrets.OAuthEnrollmentPurpose
	Mode        platformsecrets.Mode
}

type PortalEnrollmentKV interface {
	ReadClaim(context.Context) (platformsecrets.OAuthEnrollmentClaim, error)
	ReadCredentials(context.Context) (platformsecrets.OAuthEnrollmentCredentials, error)
	CreateClaim(context.Context, platformsecrets.OAuthEnrollmentClaim) error
	CreateCredentials(context.Context, platformsecrets.OAuthEnrollmentCredentials) error
}

// PreparePortalClient authenticates the installer without creating a client.
// Only a first installer can prepare. The one-shot action is fenced by both
// the Kubernetes attempt marker and the matching durable OpenBao claim.
type PreparePortalClient func(context.Context, kanameauthority.InteractiveClientSpec) (kanameauthority.PreparedInteractiveCreate, func(), error)

type openBaoPortalEnrollment struct {
	cfg      OpenBaoPortalEnrollmentConfig
	endpoint url.URL
	http     *http.Client
	store    PortalEnrollmentKV
	callback string
}

type portalPublicReceipt struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   json.RawMessage   `json:"metadata"`
	Immutable  bool              `json:"immutable,omitempty"`
	Data       map[string]string `json:"data,omitempty"`
	BinaryData map[string]string `json:"binaryData,omitempty"`
}

// EnsureOpenBaoPortalClient only invokes Kaname after a new Kubernetes CAS
// claim and the matching OpenBao CAS-0 claim are both confirmed. A caller
// observing a previous claim can publish stored credentials, never invoke
// Kaname Create. Verify mode requires the completed, immutable receipt.
func EnsureOpenBaoPortalClient(ctx context.Context, cfg OpenBaoPortalEnrollmentConfig, store PortalEnrollmentKV, prepare PreparePortalClient) (string, error) {
	issuer, issuerErr := ioriclient.NormalizeOrigin(cfg.Issuer)
	origin, originErr := ioriclient.NormalizeOrigin(cfg.PortalOrigin)
	callback := origin + cliportal.KanameOAuthCallbackPath
	if ctx == nil || store == nil || cfg.SecretName != "" || !cfg.Purpose.Valid() || !dnsSubdomain(cfg.ReceiptName) ||
		!dnsLabel.MatchString(cfg.Namespace) || !dnsLabel.MatchString(cfg.ReleaseName) ||
		!dnsLabel.MatchString(cfg.InstallationID) || !dnsLabel.MatchString(cfg.ClientName) ||
		issuerErr != nil || issuer != cfg.Issuer || originErr != nil || origin != cfg.PortalOrigin || len(callback) > 512 ||
		cfg.Audience == "" || len(cfg.Audience) > 512 || !utf8.ValidString(cfg.Audience) || strings.IndexFunc(cfg.Audience, invalidPortalAudienceRune) >= 0 ||
		(cfg.Mode != platformsecrets.ModeBootstrap && cfg.Mode != platformsecrets.ModeVerify) {
		return "", ErrInvalidConfig
	}
	endpoint, client, err := newPinnedKubernetesClient(cfg.KubernetesOrigin, cfg.RootCAs, cfg.Credential, cfg.RequestTimeout)
	if err != nil {
		return "", err
	}
	defer client.CloseIdleConnections()
	endpoint.Path = "/api/v1/namespaces/" + cfg.Namespace + "/configmaps/" + cfg.ReceiptName
	p := openBaoPortalEnrollment{cfg: cfg, endpoint: endpoint, http: client, store: store, callback: callback}
	marker, metadata, err := p.read(ctx)
	if err != nil {
		return "", err
	}
	if marker.Immutable || len(marker.Data) != 0 || cfg.Mode == platformsecrets.ModeVerify {
		return p.resume(ctx, marker, metadata)
	}
	return p.install(ctx, marker, metadata, prepare)
}

func invalidPortalAudienceRune(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r)
}

func (p openBaoPortalEnrollment) install(ctx context.Context, marker portalPublicReceipt, metadata portalEnrollmentMetadata, prepare PreparePortalClient) (string, error) {
	_, claimErr := p.store.ReadClaim(ctx)
	credential, credentialErr := p.store.ReadCredentials(ctx)
	clear(credential.Client.ClientSecret)
	if !errors.Is(claimErr, platformsecrets.ErrNotFound) || !errors.Is(credentialErr, platformsecrets.ErrNotFound) {
		return "", errors.New("portal OAuth installation requires confirmed absence of the KV claim and credentials")
	}
	if prepare == nil {
		return "", errors.New("portal OAuth installation requires a Kaname enrollment registrar")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", errors.New("could not identify the portal OAuth enrollment attempt")
	}
	claim := platformsecrets.OAuthEnrollmentClaim{Attempt: hex.EncodeToString(nonce[:]), Binding: p.binding(metadata.UID)}
	// Bootstrap minting can provision a shared service-account key on cold
	// start. Leave the installation pristine if the principal cannot yet be
	// confirmed. A later Job attempt can then repeat only preparation.
	create, release, err := prepare(ctx, p.spec(metadata.UID, claim.Attempt))
	if release != nil {
		defer release()
	}
	if err != nil {
		if stage := kanameauthority.InteractiveClientFailureStage(err); stage != "" {
			return "", fmt.Errorf("portal OAuth preparation failed before reservation (%s)", stage)
		}
		return "", errors.New("portal OAuth preparation failed before reserving the Kaname attempt")
	}
	if create == nil || ctx.Err() != nil {
		return "", errors.New("portal OAuth preparation returned no active enrollment action")
	}
	marker.Data = map[string]string{receiptAttemptKey: claim.Attempt}
	p.write(ctx, marker)
	observed, current, err := p.read(ctx)
	if err != nil || current.UID != metadata.UID || current.ResourceVersion == metadata.ResourceVersion {
		return "", errors.New("could not confirm the portal OAuth ConfigMap claim")
	}
	if !observed.pending(claim.Attempt) {
		return p.resume(ctx, observed, current)
	}
	// A lost acknowledgement or an ambiguous write result must be reconciled
	// by reading the exact matching claim. No second CAS or RPC is attempted.
	_ = p.store.CreateClaim(ctx, claim)
	written, err := p.store.ReadClaim(ctx)
	if err != nil || written != claim {
		return "", errors.New("could not confirm the portal OAuth KV claim")
	}
	observed, current, err = p.read(ctx)
	if err != nil || current.UID != metadata.UID || !observed.pending(claim.Attempt) {
		return "", errors.New("portal OAuth ConfigMap claim changed before Kaname enrollment")
	}
	client, err := create()
	defer clear(client.ClientSecret)
	if err != nil {
		if code, ok := kanameauthority.InteractiveClientCreateStatus(err); ok {
			return "", fmt.Errorf("portal OAuth enrollment requires recovery of the recorded Kaname attempt (Create RPC %s)", code)
		}
		if stage := kanameauthority.InteractiveClientFailureStage(err); stage != "" {
			return "", fmt.Errorf("portal OAuth enrollment requires recovery of the recorded Kaname attempt (%s)", stage)
		}
		return "", errors.New("portal OAuth enrollment requires recovery of the recorded Kaname attempt")
	}
	credentials := platformsecrets.OAuthEnrollmentCredentials{Claim: claim, Client: client}
	if !credentials.Valid() {
		return "", errors.New("Kaname returned an invalid portal OAuth credential receipt")
	}
	if err := p.persistCredentials(ctx, credentials); err != nil {
		return "", err
	}
	return p.publish(ctx, current.UID, credentials)
}

func (p openBaoPortalEnrollment) persistCredentials(ctx context.Context, credentials platformsecrets.OAuthEnrollmentCredentials) error {
	_ = p.store.CreateCredentials(ctx, credentials)
	confirmed, err := p.store.ReadCredentials(ctx)
	if errors.Is(err, platformsecrets.ErrNotFound) && ctx.Err() == nil {
		// The original CAS may still be in flight. Replaying the same bytes once
		// can save the only copy if the first write never reached OpenBao.
		clear(confirmed.Client.ClientSecret)
		_ = p.store.CreateCredentials(ctx, credentials)
		confirmed, err = p.store.ReadCredentials(ctx)
	}
	defer clear(confirmed.Client.ClientSecret)
	if err != nil || confirmed.Claim != credentials.Claim || confirmed.Client.ID != credentials.Client.ID ||
		confirmed.Client.ClientID != credentials.Client.ClientID ||
		subtle.ConstantTimeCompare(confirmed.Client.ClientSecret, credentials.Client.ClientSecret) != 1 {
		return errors.New("could not confirm portal OAuth credentials in OpenBao before publication")
	}
	return nil
}

func (p openBaoPortalEnrollment) resume(ctx context.Context, marker portalPublicReceipt, metadata portalEnrollmentMetadata) (string, error) {
	attempt := marker.Data[receiptAttemptKey]
	claim := platformsecrets.OAuthEnrollmentClaim{Attempt: attempt, Binding: p.binding(metadata.UID)}
	if !claim.Valid() || (!marker.Immutable && (p.cfg.Mode != platformsecrets.ModeBootstrap || !marker.pending(attempt))) {
		return "", errors.New("portal OAuth ConfigMap has no confirmed enrollment receipt")
	}
	storedClaim, err := p.store.ReadClaim(ctx)
	if err != nil || storedClaim != claim {
		return "", errors.New("portal OAuth ConfigMap does not match the durable KV claim")
	}
	credentials, err := p.store.ReadCredentials(ctx)
	defer clear(credentials.Client.ClientSecret)
	if err != nil || !credentials.Valid() || credentials.Claim != claim {
		return "", errors.New("portal OAuth enrollment requires recovery of the claimed KV credentials")
	}
	if marker.Immutable {
		if !marker.sealed(credentials) {
			return "", errors.New("immutable portal OAuth receipt differs from OpenBao")
		}
		return credentials.Client.ClientID, nil
	}
	return p.publish(ctx, metadata.UID, credentials)
}

func (p openBaoPortalEnrollment) publish(ctx context.Context, uid string, credentials platformsecrets.OAuthEnrollmentCredentials) (string, error) {
	marker, metadata, err := p.read(ctx)
	if err != nil || metadata.UID != uid || p.binding(uid) != credentials.Claim.Binding {
		return "", errors.New("portal OAuth receipt changed before publication")
	}
	if marker.sealed(credentials) {
		return credentials.Client.ClientID, nil
	}
	if !marker.pending(credentials.Claim.Attempt) {
		return "", errors.New("portal OAuth receipt no longer contains the confirmed claim")
	}
	marker.Immutable = true
	marker.Data = map[string]string{
		receiptAttemptKey:  credentials.Claim.Attempt,
		receiptBindingKey:  credentials.Claim.Binding,
		receiptResourceKey: credentials.Client.ID,
		portalClientIDKey:  credentials.Client.ClientID,
	}
	p.write(ctx, marker)
	written, current, err := p.read(ctx)
	if err != nil || current.UID != uid || current.ResourceVersion == metadata.ResourceVersion || !written.sealed(credentials) {
		return "", errors.New("could not confirm the immutable portal OAuth receipt")
	}
	return credentials.Client.ClientID, nil
}

func (r portalPublicReceipt) pending(attempt string) bool {
	return !r.Immutable && len(r.Data) == 1 && portalAttemptPattern.MatchString(attempt) && r.Data[receiptAttemptKey] == attempt
}

func (r portalPublicReceipt) sealed(credentials platformsecrets.OAuthEnrollmentCredentials) bool {
	return r.Immutable && len(r.Data) == 4 && r.Data[receiptAttemptKey] == credentials.Claim.Attempt &&
		r.Data[receiptBindingKey] == credentials.Claim.Binding && r.Data[receiptResourceKey] == credentials.Client.ID &&
		r.Data[portalClientIDKey] == credentials.Client.ClientID
}

func (p openBaoPortalEnrollment) binding(uid string) string {
	return platformsecrets.OAuthEnrollmentBinding(p.cfg.InstallationID, p.cfg.Namespace, p.cfg.ReleaseName,
		p.cfg.ReceiptName, uid, p.cfg.Purpose, p.cfg.ClientName, p.cfg.Issuer, p.cfg.Audience, p.callback)
}

func (p openBaoPortalEnrollment) spec(uid, attempt string) kanameauthority.InteractiveClientSpec {
	return kanameauthority.InteractiveClientSpec{
		Name: p.cfg.ClientName, RedirectURI: p.callback, Audience: p.cfg.Audience,
		Labels: map[string]string{
			"iori-installation": p.cfg.InstallationID, "iori-receipt-uid": uid,
			"iori-enrollment-purpose": string(p.cfg.Purpose), "iori-enrollment-attempt": attempt,
		},
	}
}

func (p openBaoPortalEnrollment) read(ctx context.Context) (portalPublicReceipt, portalEnrollmentMetadata, error) {
	var marker portalPublicReceipt
	var metadata portalEnrollmentMetadata
	ctx, cancel := context.WithTimeout(ctx, p.cfg.RequestTimeout)
	defer cancel()
	credential, err := readCredential(ctx, p.cfg.Credential)
	if err != nil {
		return marker, metadata, errors.New("cannot authenticate to the portal OAuth receipt API")
	}
	raw, _, err := readKubernetesJSON(ctx, p.http, p.endpoint, credential, portalSecretMaxSize)
	defer clear(raw)
	if err != nil {
		return marker, metadata, errors.New("cannot read the exact portal OAuth receipt ConfigMap")
	}
	if _, err := nativecreate.DecodeObject(raw); err != nil || json.Unmarshal(raw, &marker) != nil ||
		json.Unmarshal(marker.Metadata, &metadata) != nil || marker.APIVersion != "v1" || marker.Kind != "ConfigMap" ||
		len(marker.BinaryData) != 0 || metadata.Name != p.cfg.ReceiptName || metadata.Namespace != p.cfg.Namespace ||
		metadata.DeletionTimestamp != nil || !labelName.MatchString(metadata.UID) || !validVersion(metadata.ResourceVersion) ||
		metadata.Labels[portalInstallID] != p.cfg.InstallationID || metadata.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		metadata.Annotations["meta.helm.sh/release-name"] != p.cfg.ReleaseName || metadata.Annotations["meta.helm.sh/release-namespace"] != p.cfg.Namespace ||
		metadata.Annotations[portalName] != p.cfg.ClientName || metadata.Annotations[portalIssuer] != p.cfg.Issuer ||
		metadata.Annotations[portalAudience] != p.cfg.Audience || metadata.Annotations[portalCallback] != p.callback ||
		metadata.Annotations[portalPurpose] != string(p.cfg.Purpose) {
		return portalPublicReceipt{}, portalEnrollmentMetadata{}, errors.New("invalid portal OAuth receipt ConfigMap scope")
	}
	return marker, metadata, nil
}

// Only a fresh read of the expected UID, resourceVersion and state can
// acknowledge a write. The returned HTTP status alone does not prove a claim.
func (p openBaoPortalEnrollment) write(ctx context.Context, marker portalPublicReceipt) {
	body, err := json.Marshal(marker)
	if err != nil || len(body) > portalSecretMaxSize {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, p.cfg.RequestTimeout)
	defer cancel()
	credential, err := readCredential(ctx, p.cfg.Credential)
	if err != nil {
		return
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, p.endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return
	}
	request.GetBody = nil
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	p.http.CloseIdleConnections()
	response, err := p.http.Do(request)
	if err == nil {
		response.Body.Close()
	}
}
