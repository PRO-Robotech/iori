// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	vaultACLPolicyPath       = "/v1/sys/policies/acl/"
	vaultOAuthProfilePath    = "/v1/sys/config/oauth-resource-server/"
	maxVaultMetadataResponse = 1 << 20
	maxProjectedVaultPolicy  = 256 << 10
)

var (
	errVaultMetadataConfig = errors.New("invalid Vault metadata client configuration")
	errVaultMetadataScope  = errors.New("Vault ACL policy is outside the installed projection scope")
	errVaultMetadataIO     = errors.New("Vault metadata request unavailable")
	errVaultMetadataDrift  = errors.New("Vault profile or identity differs from installed projection")
	vaultMetadataToken     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	vaultMetadataUUID      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// VaultMetadataConfig pins the primary secrets cluster, namespace, and identity
// bindings provisioned for the installation. Token has scoped access to Identity
// and the managed ACL policies, plus Agent Registry in the Vault OAuth profile.
// ProfileReadToken has access to the metadata of the chosen authentication profile.
// OpenBao may use a dedicated Kubernetes or certificate login for each purpose.
type VaultMetadataConfig struct {
	Endpoint            vaultkv.Endpoint
	DatabaseMounts      []string
	RootCAs             *x509.CertPool
	Token               string
	ProfileReadToken    string
	Timeout             time.Duration
	InstallationID      string
	ProfileDigest       string
	Profile             VaultOAuthProfile
	OpenBao             *OpenBaoJWTProfile
	OpenBaoWorkload     *OpenBaoJWTProfile
	WorkloadClients     map[string]string
	CertificateAuth     *OpenBaoCertificateAuth
	CertificateSessions *OpenBaoCertificateSessions
	KubernetesAuth      *OpenBaoKubernetesAuth
	KubernetesSessions  *OpenBaoKubernetesSessions
	SubjectEntityIDs    map[string]string
	// SubjectAliasIDs optionally pins each OpenBao JWT alias from a native readback.
	SubjectAliasIDs map[string]string
	// RetiredWorkloadClients pins policy names that can only be cleared with CAS.
	RetiredWorkloadClients map[string][]string
}

// VaultMetadataClient uses native ACL and identity management APIs for a fixed
// installation. The origin must serve the active node of the primary secrets cluster.
type VaultMetadataClient struct {
	origin           url.URL
	namespace        string
	mount            string
	databaseMounts   []string
	token            string
	profileReadToken string
	credentials      vaultMetadataCredentials
	readOnly         bool
	timeout          time.Duration
	http             *http.Client
	profile          VaultOAuthProfile
	openBao          *OpenBaoJWTProfile
	openBaoWorkload  *OpenBaoJWTProfile
	subjectEntityIDs map[string]string
	subjectAliasIDs  map[string]string
	policyNames      map[string]struct{}

	retiredPolicyNames map[string]struct{}
}

type vaultMetadataCredentials interface {
	token(context.Context, vaultMetadataPurpose) (string, error)
	invalidate(context.Context, vaultMetadataPurpose, string)
	close()
}

var _ NativeWriter = (*VaultMetadataClient)(nil)

func NewVaultMetadataClient(cfg VaultMetadataConfig) (*VaultMetadataClient, error) {
	key := ProjectionKey{InstallationID: cfg.InstallationID, ProfileDigest: cfg.ProfileDigest, SubjectID: "user:config"}
	validProfile := cfg.Profile.valid(cfg.Endpoint.Namespace)
	if profile := cfg.OpenBao; profile != nil {
		digest := vaultkv.OpenBaoProfileDigest(cfg.Endpoint, profile.AuthMount, profile.Role, profile.RevisionDigest)
		validProfile = reflect.ValueOf(cfg.Profile).IsZero() && profile.valid(cfg.Endpoint.Namespace) &&
			digest != "" && cfg.ProfileDigest == digest
		if human := profile.HumanTokenPolicies; human != nil &&
			(human.InstallationID != cfg.InstallationID || len(cfg.SubjectEntityIDs) != 0) {
			return nil, errVaultMetadataConfig
		}
	}
	if !validWorkloadClients(cfg.WorkloadClients) || !validRetiredWorkloadClients(cfg.WorkloadClients, cfg.RetiredWorkloadClients) ||
		(len(cfg.WorkloadClients) != 0 && cfg.OpenBaoWorkload == nil) ||
		(cfg.OpenBaoWorkload != nil && !validOpenBaoWorkloadProfile(cfg.Endpoint.Namespace, cfg.OpenBao, cfg.OpenBaoWorkload)) {
		return nil, errVaultMetadataConfig
	}
	if !key.Valid() || cfg.Endpoint.AuthMode != vaultkv.AuthProtectedOAuth || cfg.Endpoint.Validate() != nil ||
		!workloaddelivery.ValidDatabaseMounts(cfg.Endpoint, cfg.DatabaseMounts) ||
		!validProfile || cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.Timeout <= 0 {
		return nil, errVaultMetadataConfig
	}
	if (cfg.CertificateSessions != nil && cfg.CertificateAuth == nil) ||
		(cfg.KubernetesSessions != nil && cfg.KubernetesAuth == nil) ||
		(cfg.CertificateAuth != nil && cfg.KubernetesAuth != nil) {
		return nil, errVaultMetadataConfig
	}
	if cfg.CertificateAuth == nil && cfg.KubernetesAuth == nil && (!validVaultMetadataToken(cfg.Token) ||
		!validVaultMetadataToken(cfg.ProfileReadToken) || cfg.Token == cfg.ProfileReadToken) {
		return nil, errVaultMetadataConfig
	}
	if cfg.SubjectAliasIDs != nil && (cfg.OpenBao == nil || len(cfg.SubjectAliasIDs) != len(cfg.SubjectEntityIDs)) {
		return nil, errVaultMetadataConfig
	}
	origin, err := url.Parse(cfg.Endpoint.Origin)
	if err != nil {
		return nil, errVaultMetadataConfig
	}
	timeout := min(cfg.Timeout, vaultkv.MaxOperationTime)
	trust := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: cfg.RootCAs.Clone()}
	var certCredentials *openBaoMetadataCredentials
	var kubernetesCredentials *openBaoKubernetesCredentials
	if cfg.CertificateAuth != nil {
		pinOpenBaoServer(trust, cfg.CertificateAuth.ServerSPKISHA256)
		certCredentials, err = openBaoCredentials(cfg, trust, timeout)
		if err != nil {
			return nil, err
		}
	}
	if cfg.KubernetesAuth != nil {
		pinOpenBaoServer(trust, cfg.KubernetesAuth.ServerSPKISHA256)
		kubernetesCredentials, err = newOpenBaoKubernetesCredentials(cfg, trust, timeout)
		if err != nil {
			return nil, err
		}
	}
	client := &VaultMetadataClient{
		origin: *origin, namespace: cfg.Endpoint.Namespace, mount: cfg.Endpoint.KVMount,
		databaseMounts: slices.Clone(cfg.DatabaseMounts),
		token:          cfg.Token, profileReadToken: cfg.ProfileReadToken, timeout: timeout, profile: cfg.Profile,
		subjectEntityIDs: make(map[string]string, len(cfg.SubjectEntityIDs)),
		subjectAliasIDs:  make(map[string]string, len(cfg.SubjectAliasIDs)),
		policyNames:      make(map[string]struct{}, len(cfg.SubjectEntityIDs)+len(cfg.WorkloadClients)),
		http:             newVaultMetadataHTTPClient(trust, timeout),

		retiredPolicyNames: make(map[string]struct{}),
	}
	client.profile.SupportedAlgorithms = slices.Clone(cfg.Profile.SupportedAlgorithms)
	slices.Sort(client.profile.SupportedAlgorithms)
	client.profile.Audiences = slices.Clone(cfg.Profile.Audiences)
	if cfg.OpenBao != nil {
		profile := *cfg.OpenBao
		profile.Audiences = sortedCopy(profile.Audiences)
		profile.SupportedAlgorithms = sortedCopy(profile.SupportedAlgorithms)
		if profile.HumanTokenPolicies != nil {
			human := *profile.HumanTokenPolicies
			profile.HumanTokenPolicies = &human
		}
		client.openBao = &profile
	}
	if cfg.OpenBaoWorkload != nil {
		profile := *cfg.OpenBaoWorkload
		profile.Audiences = slices.Clone(profile.Audiences)
		profile.SupportedAlgorithms = sortedCopy(profile.SupportedAlgorithms)
		client.openBaoWorkload = &profile
	}
	for subject, keyID := range cfg.WorkloadClients {
		if _, exists := cfg.SubjectEntityIDs[subject]; exists {
			return nil, errVaultMetadataConfig
		}
		client.policyNames[workloadPolicyName(keyID)] = struct{}{}
	}
	for _, retired := range cfg.RetiredWorkloadClients {
		for _, keyID := range retired {
			client.retiredPolicyNames[workloadPolicyName(keyID)] = struct{}{}
		}
	}
	seenEntityIDs := make(map[string]bool, len(cfg.SubjectEntityIDs))
	seenOAuthSubjects := make(map[string]bool, len(cfg.SubjectEntityIDs))
	for subject, entityID := range cfg.SubjectEntityIDs {
		key.SubjectID = subject
		name := PolicyName(key)
		_, oauthSubject, _ := strings.Cut(subject, ":")
		if name == "" || !vaultMetadataUUID.MatchString(entityID) || seenEntityIDs[entityID] || seenOAuthSubjects[oauthSubject] {
			return nil, errVaultMetadataConfig
		}
		client.subjectEntityIDs[subject] = entityID
		client.policyNames[name] = struct{}{}
		seenEntityIDs[entityID], seenOAuthSubjects[oauthSubject] = true, true
		if cfg.SubjectAliasIDs != nil {
			aliasID := cfg.SubjectAliasIDs[subject]
			if !openBaoLoginID(aliasID) || seenEntityIDs[aliasID] {
				return nil, errVaultMetadataConfig
			}
			client.subjectAliasIDs[oauthSubject], seenEntityIDs[aliasID] = aliasID, true
		}
	}
	if certCredentials != nil {
		if cfg.CertificateSessions != nil {
			cfg.CertificateSessions.attach(cfg, certCredentials)
		}
		client.credentials = certCredentials
	}
	if kubernetesCredentials != nil {
		if cfg.KubernetesSessions != nil {
			cfg.KubernetesSessions.attach(cfg, kubernetesCredentials)
		}
		client.credentials = kubernetesCredentials
		client.readOnly = cfg.KubernetesAuth.Metadata.ServiceAccountName == openBaoKubernetesProofServiceAccount
	}
	return client, nil
}

func newVaultMetadataHTTPClient(trust *tls.Config, timeout time.Duration) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: timeout}).DialContext,
			TLSClientConfig:        trust,
			TLSHandshakeTimeout:    timeout,
			ResponseHeaderTimeout:  timeout,
			MaxResponseHeaderBytes: 32 << 10,
			DisableCompression:     true,
			Protocols:              protocols,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func validVaultMetadataToken(token string) bool {
	return len(token) <= 16<<10 && vaultMetadataToken.MatchString(token)
}

func (c *VaultMetadataClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
		if c.credentials != nil {
			c.credentials.close()
		}
	}
}

// ReadPolicy returns the stored document verbatim, with OpenBao's exact CAS metadata.
func (c *VaultMetadataClient) ReadPolicy(ctx context.Context, name string) (NativePolicy, error) {
	if !c.isManagedPolicy(name) {
		return NativePolicy{}, errVaultMetadataScope
	}
	fields, found, err := c.read(ctx, vaultACLPolicyPath+name, vaultMetadataAccess)
	if err != nil {
		return NativePolicy{}, err
	}
	snapshot := NativePolicy{Name: name, Found: found}
	if !found {
		if c.openBao != nil {
			snapshot.Version = -1
		}
		return snapshot, nil
	}
	// The REST reference also shows bare name/policy. Reject simultaneous
	// representations to keep the observed policy's provenance unambiguous.
	if data, enclosed := fields["data"]; enclosed {
		_, hasName := fields["name"]
		_, hasPolicy := fields["policy"]
		_, hasVersion := fields["version"]
		_, hasCASRequired := fields["cas_required"]
		fields, found = vaultMetadataObject(data)
		if !found || hasName || hasPolicy || hasVersion || hasCASRequired {
			return NativePolicy{}, errVaultMetadataIO
		}
	}
	var foundName string
	var policy *string
	if json.Unmarshal(fields["name"], &foundName) != nil || foundName != name ||
		json.Unmarshal(fields["policy"], &policy) != nil || policy == nil {
		return NativePolicy{}, errVaultMetadataIO
	}
	snapshot.Document = *policy
	if c.openBao != nil {
		var version *int
		var required *bool
		// On OpenBao 2.7.3, CAS=0 can also match an absent policy. Require
		// a positive version so that an update cannot recreate a deleted one.
		if json.Unmarshal(fields["version"], &version) != nil || version == nil || *version <= 0 ||
			json.Unmarshal(fields["cas_required"], &required) != nil || required == nil {
			return NativePolicy{}, errVaultMetadataIO
		}
		snapshot.Version, snapshot.CASRequired = *version, *required
	}
	return snapshot, nil
}

func (c *VaultMetadataClient) WritePolicy(ctx context.Context, previous NativePolicy, policy string) (NativePolicy, error) {
	if !c.isManagedPolicy(previous.Name) || len(policy) > maxProjectedVaultPolicy || !utf8.ValidString(policy) {
		return NativePolicy{}, errVaultMetadataScope
	}
	if _, retired := c.retiredPolicyNames[previous.Name]; retired &&
		(c.openBaoWorkload == nil || c.openBao == nil || !previous.Found || previous.Version <= 0 || policy != emptyWorkloadPolicy) {
		return NativePolicy{}, errVaultMetadataScope
	}
	if acl, ok := decodeNativePolicy(policy, c.mount, c.databaseMounts...); !ok ||
		(strings.HasPrefix(previous.Name, workloadPolicyPrefix) && !workloadReadOnlyACL(c.mount, acl)) {
		return NativePolicy{}, errVaultMetadataScope
	}
	write := struct {
		Policy      string `json:"policy"`
		CAS         *int   `json:"cas,omitempty"`
		CASRequired *bool  `json:"cas_required,omitempty"`
	}{Policy: policy}
	expected := NativePolicy{Name: previous.Name, Document: policy, Found: true}
	if c.openBao != nil {
		update := previous.Found && previous.Version > 0 && previous.Version < math.MaxInt
		create := !previous.Found && previous.Version == -1 && !previous.CASRequired && previous.Document == ""
		if !update && !create {
			return NativePolicy{}, errVaultMetadataScope
		}
		// POST resets omitted options. Require CAS on this and every later
		// write so that an unconditional update cannot overwrite the ACL.
		expected.Version, expected.CASRequired = max(previous.Version, 0)+1, true
		write.CAS, write.CASRequired = &previous.Version, &expected.CASRequired
	} else if previous.Version != 0 || previous.CASRequired {
		return NativePolicy{}, errVaultMetadataScope
	}
	payload, err := json.Marshal(write)
	if err != nil {
		return NativePolicy{}, errVaultMetadataScope
	}
	if err := c.mutatePolicy(ctx, http.MethodPost, previous.Name, payload); err != nil {
		return NativePolicy{}, err
	}
	return expected, nil
}

func (c *VaultMetadataClient) DeletePolicy(ctx context.Context, name string) error {
	if !c.isManagedPolicy(name) || strings.HasPrefix(name, workloadPolicyPrefix) {
		return errVaultMetadataScope
	}
	if c.openBao != nil && c.openBao.HumanTokenPolicies != nil &&
		strings.HasPrefix(name, openBaoHumanPolicyPrefix(c.openBao.HumanTokenPolicies.InstallationID)) {
		return errVaultMetadataScope
	}
	return c.mutatePolicy(ctx, http.MethodDelete, name, nil)
}

func (c *VaultMetadataClient) isManagedPolicy(name string) bool {
	if c == nil {
		return false
	}
	_, active := c.policyNames[name]
	_, retired := c.retiredPolicyNames[name]
	if active || retired {
		return true
	}
	if c.openBao == nil || c.openBao.HumanTokenPolicies == nil {
		return false
	}
	installation := c.openBao.HumanTokenPolicies.InstallationID
	subject, human := strings.CutPrefix(name, openBaoHumanPolicyPrefix(installation))
	return human && name == OpenBaoHumanPolicyName(installation, "user:"+subject)
}

func (c *VaultMetadataClient) mutatePolicy(ctx context.Context, method, name string, payload []byte) error {
	resp, err := c.request(ctx, method, vaultACLPolicyPath+name, vaultMetadataAccess, payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Content-Encoding") != "" || ctx.Err() != nil {
		return errVaultMetadataIO
	}
	return nil
}

func (c *VaultMetadataClient) request(ctx context.Context, method, path string, purpose vaultMetadataPurpose, payload []byte) (*http.Response, error) {
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil {
		return nil, errVaultMetadataIO
	}
	identityLookup := purpose == vaultProfileRead && method == http.MethodPost && path == "/v1/identity/lookup/entity"
	if method != http.MethodGet && !identityLookup && (c.readOnly || purpose == vaultProfileRead) {
		return nil, errVaultMetadataScope
	}
	endpoint := c.origin
	endpoint.Path = path
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, errVaultMetadataIO
	}
	token := c.token
	if c.credentials != nil {
		token, err = c.credentials.token(ctx, purpose)
		if err != nil {
			return nil, err
		}
	} else if purpose == vaultProfileRead {
		token = c.profileReadToken
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("X-Vault-Forward", "active-node")
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	if len(payload) != 0 {
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errVaultMetadataIO
	}
	if c.credentials != nil && resp.StatusCode == http.StatusForbidden {
		c.credentials.invalidate(ctx, purpose, token)
	}
	return resp, nil
}

func (c *VaultMetadataClient) read(ctx context.Context, path string, purpose vaultMetadataPurpose) (map[string]json.RawMessage, bool, error) {
	resp, err := c.request(ctx, http.MethodGet, path, purpose, nil)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || resp.ContentLength > maxVaultMetadataResponse ||
		resp.Header.Get("Content-Encoding") != "" || (resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound) {
		return nil, false, errVaultMetadataIO
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxVaultMetadataResponse+1))
	if err != nil || len(raw) > maxVaultMetadataResponse || ctx.Err() != nil || !utf8.Valid(raw) {
		return nil, false, errVaultMetadataIO
	}
	// JCS rejects duplicate members throughout the document. The original
	// bytes retain the server's exact integer and string types for decoding.
	if _, err := jcs.Transform(raw); err != nil {
		return nil, false, errVaultMetadataIO
	}
	fields, ok := vaultMetadataObject(raw)
	if !ok {
		return nil, false, errVaultMetadataIO
	}
	if resp.StatusCode == http.StatusNotFound && len(fields) == 1 && vaultMetadataEmptyArray(fields["errors"]) {
		return nil, false, nil
	}
	if _, hasErrors := fields["errors"]; resp.StatusCode != http.StatusOK || hasErrors ||
		vaultMetadataPresent(fields["auth"]) || vaultMetadataPresent(fields["wrap_info"]) ||
		(vaultMetadataPresent(fields["warnings"]) && !vaultMetadataEmptyArray(fields["warnings"])) {
		return nil, false, errVaultMetadataIO
	}
	return fields, true, nil
}

func (c *VaultMetadataClient) readData(ctx context.Context, path string, purpose vaultMetadataPurpose, out any) (bool, error) {
	fields, found, err := c.read(ctx, path, purpose)
	if err != nil || !found {
		return false, err
	}
	if _, ok := vaultMetadataObject(fields["data"]); !ok || json.Unmarshal(fields["data"], out) != nil {
		return false, errVaultMetadataIO
	}
	return true, nil
}

func vaultMetadataObject(raw []byte) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, false
	}
	for name := range fields {
		if name != strings.ToLower(name) {
			return nil, false
		}
	}
	return fields, true
}

func vaultMetadataPresent(raw json.RawMessage) bool {
	return len(raw) != 0 && string(raw) != "null"
}

func vaultMetadataEmptyArray(raw json.RawMessage) bool {
	var values []json.RawMessage
	return json.Unmarshal(raw, &values) == nil && values != nil && len(values) == 0
}
