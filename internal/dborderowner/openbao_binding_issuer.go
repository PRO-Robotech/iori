// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenBaoBindingIssuerEnrollment names one pre-enrolled native role and
// policy for a single literal KV v2 subkeys path in this Environment.
type OpenBaoBindingIssuerEnrollment struct {
	Read         OpenBaoBindingRead
	Role, Policy string
}

// OpenBaoBindingIssuerCredential is a dedicated credential for the exact
// auth/token/create/<role> endpoint. Its ACL grants update on that route.
// OpenBao requires a credential without a use limit to create child tokens.
type OpenBaoBindingIssuerCredential struct {
	Vault     vaultkv.Endpoint
	Path      string
	Token     string
	ExpiresAt time.Time
}

// OpenBaoBindingReadEvidence is the current native enrollment for a single
// authorized metadata read. Its installation fence covers the namespace,
// mount, role and policy until ValidUntil.
type OpenBaoBindingReadEvidence struct {
	Read                   OpenBaoBindingRead
	Enrollment             databaseidentity.OpenBaoEnrollment
	MeasuredAt, ValidUntil time.Time
	TokenExplicitMaxTTL    time.Duration
}

type OpenBaoBindingIssuerConfig struct {
	Scope             Scope
	Vault             vaultkv.Endpoint
	VaultPathPrefix   string
	EnvironmentScoped bool
	RootCAs           *x509.CertPool
	ServerSPKISHA256  [sha256.Size]byte
	Timeout           time.Duration
	TokenTTL          time.Duration
	Enrollments       []OpenBaoBindingIssuerEnrollment
	Credential        func(context.Context, OpenBaoBindingIssuerEnrollment) (OpenBaoBindingIssuerCredential, error)
	// VerifyEnrollment independently confirms the active role and policy
	// through the returned deadline. The role allows exactly the named
	// policy and only one-use, nonrenewable orphan service credentials with
	// a hard maximum TTL of 30 seconds and no default or identity policy.
	// The policy grants only read on the literal subkeys path. The verified
	// operator enrollment must fence changes through the evidence deadline.
	VerifyEnrollment func(context.Context, OpenBaoBindingIssuerEnrollment) (time.Time, error)
	// VerifyReadEnrollment supplies the same native role and policy guarantees,
	// together with the observed Environment incarnation for this exact read.
	VerifyReadEnrollment func(context.Context, OpenBaoBindingIssuerEnrollment) (OpenBaoBindingReadEvidence, error)
}

type openBaoBindingIssuer struct {
	config   OpenBaoBindingIssuerConfig
	bindings map[OpenBaoBindingRead]OpenBaoBindingIssuerEnrollment
	origin   url.URL
	http     *http.Client
}

const openBaoBindingCreatePath = "auth/token/create/"

// OpenBaoScopedBindingMetadataTokenTTL is the native role's hard maximum
// for a dynamically enrolled Environment metadata credential.
const OpenBaoScopedBindingMetadataTokenTTL = 5 * time.Second

var (
	openBaoBindingIssuerName     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
	openBaoBindingIssuerSource   = regexp.MustCompile(`^db-[0-9a-f]{64}$`)
	openBaoBindingIssuerResponse = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

// NewOpenBaoBindingIssuer issues an owner-only native read token. The caller
// must obtain the read from the authorized metadata observer, which sends a
// single GET with ?version=1. Native KV v2 ACLs constrain the path, not the
// query version. Issuance cannot stand in for original-actor authorization.
func NewOpenBaoBindingIssuer(cfg OpenBaoBindingIssuerConfig) (IssueOpenBaoBindingCredential, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	parsed, parseErr := url.Parse(origin)
	mount, _, _ := strings.Cut(cfg.Vault.KVMount+"/data/", "/data/")
	first, _, _ := strings.Cut(mount, "/")
	dataPrefix := mount + "/data/"
	relative, underMount := strings.CutPrefix(cfg.VaultPathPrefix, dataPrefix)
	binding := Config{Scope: cfg.Scope, Vault: cfg.Vault, VaultPathPrefix: cfg.VaultPathPrefix}
	if err != nil || parseErr != nil || origin != cfg.Vault.Origin || cfg.Vault.Validate() != nil || cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		!cfg.Scope.valid() || mount != cfg.Vault.KVMount || first == "identity" || first == "cubbyhole" || !underMount || relative == "" ||
		(cfg.EnvironmentScoped && cfg.Vault.Namespace != cfg.Scope.openBaoNamespace()) ||
		!binding.validReference(binding.expectedBinding(Key{Scope: cfg.Scope, RequestID: "record"}).Reference) ||
		cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		cfg.Timeout <= 0 || cfg.TokenTTL < time.Second || cfg.TokenTTL > maxOpenBaoMetadataTokenTTL || cfg.TokenTTL%time.Second != 0 ||
		len(cfg.Enrollments) == 0 || cfg.Credential == nil ||
		(cfg.VerifyReadEnrollment != nil) != cfg.EnvironmentScoped || (cfg.VerifyEnrollment != nil) == cfg.EnvironmentScoped {
		return nil, ErrInvalid
	}
	bindings := make(map[OpenBaoBindingRead]OpenBaoBindingIssuerEnrollment, len(cfg.Enrollments))
	roles := make(map[string]struct{}, len(cfg.Enrollments))
	policies := make(map[string]struct{}, len(cfg.Enrollments))
	subkeysPrefix := mount + "/subkeys/" + relative + "/"
	for _, enrollment := range cfg.Enrollments {
		read := enrollment.Read
		source, exactPrefix := strings.CutPrefix(read.Path, subkeysPrefix)
		_, duplicateRead := bindings[read]
		_, duplicateRole := roles[enrollment.Role]
		_, duplicatePolicy := policies[enrollment.Policy]
		if read.Scope != cfg.Scope || read.Vault != cfg.Vault || read.Version != "1" || !exactPrefix || !openBaoBindingIssuerSource.MatchString(source) ||
			!openBaoBindingIssuerName.MatchString(enrollment.Role) || !openBaoBindingIssuerName.MatchString(enrollment.Policy) ||
			enrollment.Policy == "root" || enrollment.Policy == "default" || duplicateRead || duplicateRole || duplicatePolicy {
			return nil, ErrInvalid
		}
		bindings[read], roles[enrollment.Role], policies[enrollment.Policy] = enrollment, struct{}{}, struct{}{}
	}
	cfg.Timeout = min(cfg.Timeout, vaultkv.MaxOperationTime)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	client := &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: cfg.Timeout}).DialContext,
			TLSClientConfig: &tls.Config{
				RootCAs: cfg.RootCAs.Clone(), MinVersion: tls.VersionTLS13,
				VerifyConnection: func(state tls.ConnectionState) error {
					if len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKISHA256 {
						return ErrUnavailable
					}
					return nil
				},
			},
			TLSHandshakeTimeout: cfg.Timeout, ResponseHeaderTimeout: cfg.Timeout, MaxResponseHeaderBytes: 32 << 10,
			DisableCompression: true, DisableKeepAlives: true, Protocols: protocols,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	cfg.Enrollments = nil
	issuer := openBaoBindingIssuer{config: cfg, bindings: bindings, origin: *parsed, http: client}
	return issuer.issue, nil
}

func (i *openBaoBindingIssuer) issue(ctx context.Context, read OpenBaoBindingRead) (OpenBaoBindingCredential, error) {
	var none OpenBaoBindingCredential
	enrollment, enrolled := i.bindings[read]
	if ctx == nil || ctx.Err() != nil || !enrolled {
		return none, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, i.config.Timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	evidence, err := i.verifyRead(ctx, enrollment)
	validThrough := evidence.ValidUntil
	// Reserve the whole remaining transport window in the enrollment. OpenBao
	// starts the native lease when it processes the POST, after our local start.
	ttl := min(i.config.TokenTTL, validThrough.Sub(deadline)).Truncate(time.Second)
	roleCapsTTL := i.config.EnvironmentScoped && evidence.TokenExplicitMaxTTL == OpenBaoScopedBindingMetadataTokenTTL
	if roleCapsTTL {
		ttl = min(ttl, evidence.TokenExplicitMaxTTL)
	}
	if err != nil || ctx.Err() != nil || ttl < time.Second {
		return none, ErrUnavailable
	}
	parent, err := i.config.Credential(ctx, enrollment)
	started := time.Now().UTC()
	if err != nil || ctx.Err() != nil || parent.Path != openBaoBindingCreatePath+enrollment.Role || parent.Vault != read.Vault ||
		!started.Before(parent.ExpiresAt) || len(parent.Token) > 16<<10 || !openBaoMetadataToken.MatchString(parent.Token) {
		return none, ErrUnavailable
	}
	ctx, stop := context.WithDeadline(ctx, parent.ExpiresAt)
	defer stop()
	token, actualTTL := i.create(ctx, parent, enrollment.Policy, ttl, roleCapsTTL)
	expiresAt := started.Add(actualTTL)
	for _, limit := range []time.Time{deadline, validThrough, parent.ExpiresAt} {
		if limit.Before(expiresAt) {
			expiresAt = limit
		}
	}
	if token == "" || token == parent.Token || ctx.Err() != nil || !time.Now().Before(expiresAt) {
		return none, ErrUnavailable
	}
	return OpenBaoBindingCredential{Read: read, Token: token, ExpiresAt: expiresAt.UTC(), Enrollment: evidence.Enrollment}, nil
}

func (i *openBaoBindingIssuer) verifyRead(ctx context.Context, enrollment OpenBaoBindingIssuerEnrollment) (OpenBaoBindingReadEvidence, error) {
	if !i.config.EnvironmentScoped {
		until, err := i.config.VerifyEnrollment(ctx, enrollment)
		return OpenBaoBindingReadEvidence{ValidUntil: until}, err
	}
	started := time.Now()
	evidence, err := i.config.VerifyReadEnrollment(ctx, enrollment)
	now := time.Now()
	if err != nil || ctx.Err() != nil || evidence.Read != enrollment.Read ||
		!validOpenBaoEnrollment(i.config.Scope, enrollment.Read.Vault, true, evidence.Enrollment) ||
		evidence.MeasuredAt.Before(started) || evidence.MeasuredAt.After(now) || !now.Before(evidence.ValidUntil) ||
		evidence.ValidUntil.After(evidence.MeasuredAt.Add(maxOpenBaoMetadataTokenTTL)) {
		return OpenBaoBindingReadEvidence{}, ErrUnavailable
	}
	return evidence, nil
}

type openBaoBindingCreateRequest struct {
	Policies        []string `json:"policies"`
	TTL             string   `json:"ttl"`
	ExplicitMaxTTL  string   `json:"explicit_max_ttl"`
	Type            string   `json:"type"`
	NumUses         int      `json:"num_uses"`
	Renewable       bool     `json:"renewable"`
	NoDefaultPolicy bool     `json:"no_default_policy"`
}

type openBaoScopedBindingCreateRequest struct {
	Policies        string `json:"policies"`
	TTL             string `json:"ttl"`
	Type            string `json:"type"`
	NumUses         string `json:"num_uses"`
	Renewable       string `json:"renewable"`
	NoDefaultPolicy string `json:"no_default_policy"`
}

func (i *openBaoBindingIssuer) create(ctx context.Context, parent OpenBaoBindingIssuerCredential, policy string, ttl time.Duration,
	roleCapsTTL bool,
) (string, time.Duration) {
	var value any = openBaoBindingCreateRequest{Policies: []string{policy}, TTL: ttl.String(), ExplicitMaxTTL: ttl.String(),
		Type: "service", NumUses: 1, Renewable: false, NoDefaultPolicy: true}
	if roleCapsTTL {
		// The ACL matches literal scalars before the backend decodes them.
		// The role's explicit max TTL is stable through the verified lease.
		value = openBaoScopedBindingCreateRequest{Policies: policy, TTL: ttl.String(),
			Type: "service", NumUses: "1", Renewable: "false", NoDefaultPolicy: "true"}
	}
	body, err := json.Marshal(value)
	if err != nil {
		return "", 0
	}
	endpoint := i.origin
	endpoint.Path = "/v1/" + parent.Path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return "", 0
	}
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("X-Vault-No-Request-Forwarding", "true")
	req.Header.Set("X-Vault-Token", parent.Token)
	if namespace := parent.Vault.Namespace; namespace != "" {
		req.Header.Set("X-Vault-Namespace", namespace)
	}
	response, err := i.http.Do(req)
	if err != nil {
		return "", 0
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoMetadataBody {
		return "", 0
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoMetadataBody+1))
	defer clear(raw)
	if err != nil || len(raw) > maxOpenBaoMetadataBody || ctx.Err() != nil {
		return "", 0
	}
	return decodeOpenBaoBindingToken(raw, policy, ttl)
}

func decodeOpenBaoBindingToken(raw []byte, policy string, requestedTTL time.Duration) (string, time.Duration) {
	if !utf8.Valid(raw) {
		return "", 0
	}
	// OpenBao uses ordinary JSON. Validate the original bytes for duplicates
	// before decoding them, and preserve the original integer representation.
	canonical, err := jcs.Transform(raw)
	clear(canonical)
	if err != nil {
		return "", 0
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var root map[string]any
	if decoder.Decode(&root) != nil {
		return "", 0
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", 0
	}
	id, _ := root["request_id"].(string)
	if !openBaoBindingFields(root, "request_id", "lease_id", "lease_duration", "renewable", "data", "warnings", "wrap_info", "auth", "mount_type") ||
		!openBaoBindingIssuerResponse.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" ||
		root["lease_id"] != "" || root["lease_duration"] != json.Number("0") || root["renewable"] != false ||
		root["data"] != nil || root["wrap_info"] != nil || !openBaoBindingEmptyArray(root["warnings"]) ||
		(root["mount_type"] != nil && root["mount_type"] != "token") {
		return "", 0
	}
	auth, _ := root["auth"].(map[string]any)
	token, _ := auth["client_token"].(string)
	accessor, _ := auth["accessor"].(string)
	lease, _ := auth["lease_duration"].(json.Number)
	seconds, err := lease.Int64()
	if !openBaoBindingFields(auth, "client_token", "accessor", "policies", "token_policies", "identity_policies", "metadata", "lease_duration",
		"renewable", "entity_id", "token_type", "orphan", "num_uses", "mfa_requirement") ||
		err != nil || seconds < 1 || seconds > int64(requestedTTL/time.Second) || !openBaoMetadataToken.MatchString(token) || len(token) > 16<<10 ||
		!openBaoMetadataToken.MatchString(accessor) || len(accessor) > 128 || token == accessor ||
		auth["entity_id"] != "" || auth["token_type"] != "service" || auth["renewable"] != false || auth["orphan"] != true ||
		auth["num_uses"] != json.Number("1") || auth["metadata"] != nil || auth["mfa_requirement"] != nil ||
		!openBaoBindingExactlyPolicy(auth["policies"], policy) || !openBaoBindingExactlyPolicy(auth["token_policies"], policy) ||
		!openBaoBindingEmptyArray(auth["identity_policies"]) {
		return "", 0
	}
	return token, time.Duration(seconds) * time.Second
}

func openBaoBindingFields(object map[string]any, allowed ...string) bool {
	for key := range object {
		if !slices.Contains(allowed, key) {
			return false
		}
	}
	return object != nil
}

func openBaoBindingExactlyPolicy(value any, policy string) bool {
	policies, _ := value.([]any)
	return len(policies) == 1 && policies[0] == policy
}

func openBaoBindingEmptyArray(value any) bool {
	values, ok := value.([]any)
	return value == nil || (ok && len(values) == 0)
}
