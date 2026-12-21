// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

var (
	ErrInvalidProfileIdentityQuery = errors.New("invalid expected Kubernetes workload profile identity")

	// ErrProfileIdentityMismatch is an authoritative negative result for the
	// requested Namespace or ServiceAccount.
	ErrProfileIdentityMismatch = errors.New("Kubernetes workload profile identity missing or mismatched")
)

// ProfileIdentityConfig pins one trusted cluster and Kubernetes API origin.
// Use a dedicated read credential for observation of the exact Namespaces and
// ServiceAccounts covered by the workload owner. EnsureDeliveryMaterial uses
// a separate credential authorized for its scoped create.
type ProfileIdentityConfig struct {
	ClusterID   string
	Origin      string
	RootCAs     *x509.CertPool
	Credentials CredentialProvider
	Timeout     time.Duration
}

// ProfileIdentityQuery names the trusted cluster and the provisioned object
// UIDs. AccountID is the Namespace name and ApplicationID the ServiceAccount
// name.
type ProfileIdentityQuery struct {
	ClusterID         string
	AccountID         string
	ApplicationID     string
	NamespaceUID      UID
	ServiceAccountUID UID
}

type ProfileIdentityReader struct {
	clusterID   string
	origin      url.URL
	http        *http.Client
	credentials CredentialProvider
	timeout     time.Duration
}

func NewProfileIdentityReader(cfg ProfileIdentityConfig) (*ProfileIdentityReader, error) {
	if !visibleASCII(cfg.ClusterID, 128) || strings.Contains(cfg.ClusterID, "/") {
		return nil, ErrInvalidConfig
	}
	origin, client, err := newPinnedKubernetesClient(cfg.Origin, cfg.RootCAs, cfg.Credentials, cfg.Timeout)
	if err != nil {
		return nil, err
	}
	return &ProfileIdentityReader{
		clusterID: cfg.ClusterID, origin: origin, http: client, credentials: cfg.Credentials, timeout: cfg.Timeout,
	}, nil
}

// VerifyServerVersion checks the runtime version used by a version-specific
// native template model through the same pinned API connection as material reads.
func (r *ProfileIdentityReader) VerifyServerVersion(ctx context.Context, expected string) error {
	if r == nil || r.http == nil || !visibleASCII(expected, 128) {
		return ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return err
	}
	endpoint := r.origin
	endpoint.Path = "/version"
	raw, _, err := readKubernetesJSONResponse(ctx, r.http, endpoint, credential, 16<<10, false)
	if err != nil {
		return err
	}
	var gitVersion string
	if !utf8.Valid(raw) || readObject(raw, map[string]any{"gitVersion": &gitVersion}) != nil || gitVersion != expected {
		return ErrProfileIdentityMismatch
	}
	return ctx.Err()
}

// CheckNamespace verifies the parent lifetime before creating its ServiceAccount.
func (r *ProfileIdentityReader) CheckNamespace(ctx context.Context, clusterID, accountID string, uid UID) error {
	if r == nil || r.http == nil {
		return ErrInvalidConfig
	}
	if clusterID != r.clusterID || !nameform.OK(accountID) || !visibleASCII(string(uid), 512) {
		return ErrInvalidProfileIdentityQuery
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return err
	}
	_, err = r.checkResource(ctx, credential, "/api/v1/namespaces/"+accountID, profileIdentityResource{
		kind: "Namespace", resource: "namespaces", name: accountID, uid: uid,
	})
	return err
}

// CheckServiceAccount verifies the lifetime of a Kubernetes ServiceAccount
// using the UID from an authenticated request.
func (r *ProfileIdentityReader) CheckServiceAccount(ctx context.Context, namespace, name string, uid UID) error {
	if r == nil || r.http == nil {
		return ErrInvalidConfig
	}
	if !nameform.OK(namespace) || !dnsSubdomain(name) || !visibleASCII(string(uid), 512) {
		return ErrInvalidProfileIdentityQuery
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return err
	}
	path := "/api/v1/namespaces/" + namespace + "/serviceaccounts/" + name
	_, err = r.checkResource(ctx, credential, path, profileIdentityResource{
		kind: "ServiceAccount", resource: "serviceaccounts", name: name, namespace: namespace, uid: uid,
	})
	return err
}

// Check verifies a live ServiceAccount between Most Recent reads of the exact
// active Namespace. All reads share one credential and deadline. A positive
// result is a point observation and needs a fresh check for a later decision.
func (r *ProfileIdentityReader) Check(ctx context.Context, query ProfileIdentityQuery) error {
	if r == nil || r.http == nil {
		return ErrInvalidConfig
	}
	if !r.validIdentityQuery(query) {
		return ErrInvalidProfileIdentityQuery
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return err
	}
	return r.checkProfileIdentity(ctx, credential, query)
}

func (r *ProfileIdentityReader) validIdentityQuery(query ProfileIdentityQuery) bool {
	return query.ClusterID == r.clusterID && nameform.OK(query.AccountID) &&
		dnsSubdomain(query.ApplicationID) && visibleASCII(string(query.NamespaceUID), 512) &&
		visibleASCII(string(query.ServiceAccountUID), 512)
}

// ReadInstalledProfileIdentity resolves the current Namespace and workload
// ServiceAccount for an already authorized installation selection.
func (r *ProfileIdentityReader) ReadInstalledProfileIdentity(ctx context.Context, account, application string) (ProfileIdentityQuery, error) {
	var empty ProfileIdentityQuery
	if r == nil || r.http == nil || ctx == nil || !nameform.OK(account) || !jwsv1.ValidApplicationID(application) {
		return empty, ErrInvalidProfileIdentityQuery
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return empty, err
	}
	namespacePath := "/api/v1/namespaces/" + account
	namespace, _, err := r.readProfileResource(ctx, credential, namespacePath, profileIdentityResource{kind: "Namespace", resource: "namespaces", name: account})
	if err != nil {
		return empty, err
	}
	serviceAccount, _, err := r.readProfileResource(ctx, credential, namespacePath+"/serviceaccounts/"+application,
		profileIdentityResource{kind: "ServiceAccount", resource: "serviceaccounts", name: application, namespace: account})
	if err != nil {
		return empty, err
	}
	identity := ProfileIdentityQuery{ClusterID: r.clusterID, AccountID: account, ApplicationID: application,
		NamespaceUID: namespace.uid, ServiceAccountUID: serviceAccount.uid}
	if !jwsv1.ValidJTI(string(namespace.uid)) || !jwsv1.ValidJTI(string(serviceAccount.uid)) || namespace.uid == serviceAccount.uid {
		return empty, ErrProfileIdentityMismatch
	}
	if err := r.checkProfileIdentity(ctx, credential, identity); err != nil {
		return empty, err
	}
	return identity, nil
}

func (r *ProfileIdentityReader) checkProfileIdentity(ctx context.Context, credential string, query ProfileIdentityQuery) error {
	namespacePath := "/api/v1/namespaces/" + query.AccountID
	namespace := profileIdentityResource{
		kind: "Namespace", resource: "namespaces", name: query.AccountID, uid: query.NamespaceUID,
	}
	account := profileIdentityResource{
		kind: "ServiceAccount", resource: "serviceaccounts", name: query.ApplicationID, namespace: query.AccountID, uid: query.ServiceAccountUID,
	}
	if _, err := r.checkResource(ctx, credential, namespacePath, namespace); err != nil {
		return err
	}
	if _, err := r.checkResource(ctx, credential, namespacePath+"/serviceaccounts/"+query.ApplicationID, account); err != nil {
		return err
	}
	_, err := r.checkResource(ctx, credential, namespacePath, namespace)
	return err
}

type profileIdentityResource struct {
	kind, resource, name, namespace string
	uid                             UID
}

func (r *ProfileIdentityReader) checkResource(ctx context.Context, credential, path string, want profileIdentityResource) (int, error) {
	identity, status, err := r.readProfileResource(ctx, credential, path, want)
	if err != nil {
		return status, err
	}
	if identity.uid != want.uid {
		return status, ErrProfileIdentityMismatch
	}
	return status, nil
}

func (r *ProfileIdentityReader) readProfileResource(ctx context.Context, credential, path string, want profileIdentityResource) (coreIdentity, int, error) {
	endpoint := r.origin
	endpoint.Path = path
	raw, status, err := readKubernetesJSONResponse(ctx, r.http, endpoint, credential, maxPageBytes, true)
	if err != nil {
		return coreIdentity{}, status, err
	}
	if ctx.Err() != nil {
		return coreIdentity{}, status, unavailable(ctx)
	}
	if status == http.StatusNotFound {
		return coreIdentity{}, status, profileNotFound(raw, want)
	}
	identity, err := decodeCoreIdentity(raw, want.kind)
	if err != nil {
		return coreIdentity{}, status, err
	}
	if identity.name != want.name || identity.namespace != want.namespace {
		return coreIdentity{}, status, ErrInvalidResponse
	}
	terminating := false
	if want.kind == "Namespace" {
		var namespaceStatus json.RawMessage
		var phase string
		if readObject(raw, map[string]any{"status": &namespaceStatus}) != nil ||
			readObject(namespaceStatus, map[string]any{"phase": &phase}) != nil ||
			(phase != "Active" && phase != "Terminating") {
			return coreIdentity{}, status, ErrInvalidResponse
		}
		terminating = phase == "Terminating"
	}
	if ctx.Err() != nil {
		return coreIdentity{}, status, unavailable(ctx)
	}
	if identity.deletionTimestamp != nil || terminating {
		return coreIdentity{}, status, ErrProfileIdentityMismatch
	}
	return identity, status, nil
}

func profileNotFound(raw []byte, want profileIdentityResource) error {
	var kind, version, status, reason string
	var code int
	var details json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "status": &status, "reason": &reason, "code": &code, "details": &details,
	}) != nil || kind != "Status" || version != "v1" || status != "Failure" || reason != "NotFound" || code != http.StatusNotFound {
		return ErrInvalidResponse
	}
	var resource, name, group string
	if readObject(details, map[string]any{"kind": &resource, "name": &name, "group": &group}) != nil ||
		resource != want.resource || name != want.name || group != "" {
		return ErrInvalidResponse
	}
	return ErrProfileIdentityMismatch
}
