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
	"reflect"
	"strconv"
	"strings"
	"text/scanner"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenBaoBindingEnrollmentCredential grants only read on one named native
// role or ACL endpoint within the exact configured Vault namespace.
type OpenBaoBindingEnrollmentCredential struct {
	Vault     vaultkv.Endpoint
	Path      string
	Token     string
	ExpiresAt time.Time
}

type OpenBaoBindingEnrollmentReaderConfig struct {
	Scope            Scope
	Vault            vaultkv.Endpoint
	VaultPathPrefix  string
	RootCAs          *x509.CertPool
	ServerSPKISHA256 [sha256.Size]byte
	Timeout          time.Duration
	Enrollments      []OpenBaoBindingIssuerEnrollment
	// ReadCredential returns a distinct, exact read credential for each
	// requested route. It must have no issuing or policy-management privilege.
	// For Environment-scoped fences, it serves sys/namespaces/<child> from the
	// delegated iori-databases parent namespace.
	ReadCredential func(context.Context, OpenBaoBindingIssuerEnrollment, string) (OpenBaoBindingEnrollmentCredential, error)
}

// OpenBaoBindingEnrollmentFacts records current positive native observations.
// PolicyExpiresAt is zero for a policy with no configured expiry. Changes to
// the role or policy can invalidate observation contents immediately. These
// facts confer no lease and must be combined with a trusted installation fence
// before being used by OpenBaoBindingIssuerConfig.VerifyEnrollment.
type OpenBaoBindingEnrollmentFacts struct {
	Enrollment          OpenBaoBindingIssuerEnrollment
	ObservedAt          time.Time
	PolicyVersion       int64
	PolicyExpiresAt     time.Time
	TokenExplicitMaxTTL time.Duration
}

type OpenBaoBindingEnrollmentReader struct {
	credential func(context.Context, OpenBaoBindingIssuerEnrollment, string) (OpenBaoBindingEnrollmentCredential, error)
	bindings   map[OpenBaoBindingRead]OpenBaoBindingIssuerEnrollment
	timeout    time.Duration
	origin     url.URL
	http       *http.Client
}

const (
	openBaoBindingRoleReadPath   = "auth/token/roles/"
	openBaoBindingPolicyReadPath = "sys/policies/acl/"
)

// NewOpenBaoBindingEnrollmentReader pins the operator's known role and policy
// names for one database Environment. Native requests use only GET.
func NewOpenBaoBindingEnrollmentReader(cfg OpenBaoBindingEnrollmentReaderConfig) (*OpenBaoBindingEnrollmentReader, error) {
	normalized, err := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	origin, parseErr := url.Parse(normalized)
	mount, _, _ := strings.Cut(cfg.Vault.KVMount+"/data/", "/data/")
	first, _, _ := strings.Cut(mount, "/")
	relative, underMount := strings.CutPrefix(cfg.VaultPathPrefix, mount+"/data/")
	binding := Config{Scope: cfg.Scope, Vault: cfg.Vault, VaultPathPrefix: cfg.VaultPathPrefix}
	if err != nil || parseErr != nil || normalized != cfg.Vault.Origin || cfg.Vault.Validate() != nil || cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		!cfg.Scope.valid() || mount != cfg.Vault.KVMount || first == "identity" || first == "cubbyhole" || !underMount || relative == "" ||
		!binding.validReference(binding.expectedBinding(Key{Scope: cfg.Scope, RequestID: "record"}).Reference) ||
		cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) || cfg.Timeout <= 0 ||
		len(cfg.Enrollments) == 0 || cfg.ReadCredential == nil {
		return nil, ErrInvalid
	}
	bindings := make(map[OpenBaoBindingRead]OpenBaoBindingIssuerEnrollment, len(cfg.Enrollments))
	roles, policies := make(map[string]bool, len(cfg.Enrollments)), make(map[string]bool, len(cfg.Enrollments))
	prefix := mount + "/subkeys/" + relative + "/"
	for _, entry := range cfg.Enrollments {
		read := entry.Read
		source, exactPrefix := strings.CutPrefix(read.Path, prefix)
		_, duplicate := bindings[read]
		if read.Scope != cfg.Scope || read.Vault != cfg.Vault || read.Version != "1" || !exactPrefix || !openBaoBindingIssuerSource.MatchString(source) ||
			!openBaoBindingIssuerName.MatchString(entry.Role) || !openBaoBindingIssuerName.MatchString(entry.Policy) ||
			entry.Policy == "root" || entry.Policy == "default" || duplicate || roles[entry.Role] || policies[entry.Policy] {
			return nil, ErrInvalid
		}
		bindings[read], roles[entry.Role], policies[entry.Policy] = entry, true, true
	}
	timeout := min(cfg.Timeout, vaultkv.MaxOperationTime)
	pin := cfg.ServerSPKISHA256
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &OpenBaoBindingEnrollmentReader{credential: cfg.ReadCredential, bindings: bindings, timeout: timeout, origin: *origin,
		http: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
				TLSClientConfig: &tls.Config{RootCAs: cfg.RootCAs.Clone(), MinVersion: tls.VersionTLS13,
					VerifyConnection: func(state tls.ConnectionState) error {
						if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
							sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
							return ErrUnavailable
						}
						return nil
					},
				},
				TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, MaxResponseHeaderBytes: 32 << 10,
				DisableCompression: true, DisableKeepAlives: true, Protocols: protocols,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// ReadRolePolicy retrieves and validates the exact two native resources for
// entry. It returns no facts if either read fails or differs from enrollment.
func (r *OpenBaoBindingEnrollmentReader) ReadRolePolicy(ctx context.Context, entry OpenBaoBindingIssuerEnrollment) (OpenBaoBindingEnrollmentFacts, error) {
	var none OpenBaoBindingEnrollmentFacts
	if r == nil || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	if expected, enrolled := r.bindings[entry.Read]; !enrolled || expected != entry {
		return none, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	rolePath := openBaoBindingRoleReadPath + entry.Role
	roleCredential, ok := r.readCredential(ctx, entry, rolePath, entry.Read.Vault)
	if !ok {
		return none, ErrUnavailable
	}
	role := r.readNative(ctx, roleCredential, "token")
	ttl, ok := exactOpenBaoMetadataRole(role, entry)
	if !ok {
		return none, ErrUnavailable
	}
	policyPath := openBaoBindingPolicyReadPath + entry.Policy
	policyCredential, ok := r.readCredential(ctx, entry, policyPath, entry.Read.Vault)
	if !ok || policyCredential.Token == roleCredential.Token {
		return none, ErrUnavailable
	}
	policy := r.readNative(ctx, policyCredential, "system")
	version, expiresAt, ok := exactOpenBaoMetadataPolicy(policy, entry)
	observedAt := time.Now().UTC()
	if !ok || ctx.Err() != nil || (!expiresAt.IsZero() && !observedAt.Before(expiresAt)) {
		return none, ErrUnavailable
	}
	return OpenBaoBindingEnrollmentFacts{Enrollment: entry, ObservedAt: observedAt, PolicyVersion: version,
		PolicyExpiresAt: expiresAt, TokenExplicitMaxTTL: ttl}, nil
}

func (r *OpenBaoBindingEnrollmentReader) readCredential(ctx context.Context, entry OpenBaoBindingIssuerEnrollment, path string,
	vault vaultkv.Endpoint,
) (OpenBaoBindingEnrollmentCredential, bool) {
	if ctx.Err() != nil {
		return OpenBaoBindingEnrollmentCredential{}, false
	}
	credential, err := r.credential(ctx, entry, path)
	if err != nil || ctx.Err() != nil || credential.Vault != vault || credential.Path != path ||
		!time.Now().Before(credential.ExpiresAt) || len(credential.Token) > 16<<10 || !openBaoMetadataToken.MatchString(credential.Token) {
		return OpenBaoBindingEnrollmentCredential{}, false
	}
	return credential, true
}

func (r *OpenBaoBindingEnrollmentReader) readNative(ctx context.Context, credential OpenBaoBindingEnrollmentCredential, mountType string) map[string]any {
	ctx, cancel := context.WithDeadline(ctx, credential.ExpiresAt)
	defer cancel()
	endpoint := r.origin
	endpoint.Path = "/v1/" + credential.Path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("X-Vault-No-Request-Forwarding", "true")
	req.Header.Set("X-Vault-Token", credential.Token)
	if namespace := credential.Vault.Namespace; namespace != "" {
		req.Header.Set("X-Vault-Namespace", namespace)
	}
	response, err := r.http.Do(req)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoMetadataBody {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoMetadataBody+1))
	defer clear(raw)
	if err != nil || len(raw) > maxOpenBaoMetadataBody || ctx.Err() != nil {
		return nil
	}
	return openBaoBindingEnrollmentData(raw, mountType)
}

func openBaoBindingEnrollmentData(raw []byte, mountType string) map[string]any {
	root := openBaoBindingEnrollmentObject(raw)
	data, _ := root["data"].(map[string]any)
	id, _ := root["request_id"].(string)
	if data == nil || !openBaoBindingIssuerResponse.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" ||
		root["lease_id"] != "" || root["lease_duration"] != json.Number("0") || root["renewable"] != false || root["wrap_info"] != nil ||
		root["auth"] != nil || !openBaoBindingEmptyArray(root["warnings"]) || (root["mount_type"] != nil && root["mount_type"] != mountType) {
		return nil
	}
	// Native system responses can also project data fields at the top level.
	for key, value := range root {
		switch key {
		case "data", "request_id", "lease_id", "lease_duration", "renewable", "wrap_info", "auth", "warnings", "mount_type":
		default:
			if copy, ok := data[key]; !ok || !reflect.DeepEqual(copy, value) {
				return nil
			}
		}
	}
	return data
}

func exactOpenBaoMetadataRole(data map[string]any, entry OpenBaoBindingIssuerEnrollment) (time.Duration, bool) {
	const zero = json.Number("0")
	seconds, ok := openBaoBindingEnrollmentInt(data["token_explicit_max_ttl"])
	if !openBaoBindingFields(data, "name", "allowed_policies", "disallowed_policies", "allowed_policies_glob", "disallowed_policies_glob",
		"allowed_entity_aliases", "period", "token_period", "explicit_max_ttl", "token_explicit_max_ttl", "orphan", "path_suffix",
		"renewable", "token_type", "token_no_default_policy", "token_num_uses", "bound_cidrs", "token_bound_cidrs", "token_strictly_bind_ip") ||
		!ok || seconds < 1 || seconds > int64(maxOpenBaoMetadataTokenTTL/time.Second) || data["name"] != entry.Role ||
		!openBaoBindingExactlyPolicy(data["allowed_policies"], entry.Policy) || !openBaoBindingExactlyPolicy(data["disallowed_policies"], "default") ||
		!openBaoBindingEmptyArray(data["allowed_policies_glob"]) || !openBaoBindingEmptyArray(data["disallowed_policies_glob"]) ||
		!openBaoBindingEmptyArray(data["allowed_entity_aliases"]) || !openBaoBindingEmptyArray(data["bound_cidrs"]) ||
		!openBaoBindingEmptyArray(data["token_bound_cidrs"]) || (data["token_strictly_bind_ip"] != nil && data["token_strictly_bind_ip"] != false) ||
		data["period"] != zero || data["token_period"] != zero || data["path_suffix"] != "" ||
		data["orphan"] != true || data["renewable"] != false || data["token_type"] != "service" ||
		data["token_no_default_policy"] != true || data["token_num_uses"] != json.Number("1") {
		return 0, false
	}
	// OpenBao keeps a compatibility projection for the deprecated field.
	// It can be zero when only the preferred token_* field is configured.
	if legacy, present := data["explicit_max_ttl"]; present && legacy != zero && legacy != data["token_explicit_max_ttl"] {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

func exactOpenBaoMetadataPolicy(data map[string]any, entry OpenBaoBindingIssuerEnrollment) (int64, time.Time, bool) {
	var expires time.Time
	version, validVersion := openBaoBindingEnrollmentInt(data["version"])
	_, hasCAS := data["cas_required"].(bool)
	document, _ := data["policy"].(string)
	if !openBaoBindingFields(data, "name", "policy", "version", "cas_required", "modified", "expiration",
		"allow_wildcards_in_identity_templates", "allow_slashes_in_identity_templates") ||
		data["name"] != entry.Policy || !validVersion || version < 0 || !hasCAS ||
		data["allow_wildcards_in_identity_templates"] != false || data["allow_slashes_in_identity_templates"] != false ||
		!exactOpenBaoMetadataACL(document, entry.Read.Path) {
		return 0, expires, false
	}
	if value, present := data["expiration"]; present {
		text, _ := value.(string)
		var err error
		expires, err = time.Parse(time.RFC3339Nano, text)
		if err != nil || expires.IsZero() {
			return 0, time.Time{}, false
		}
	}
	return version, expires, true
}

func openBaoBindingEnrollmentInt(value any) (int64, bool) {
	number, _ := value.(json.Number)
	parsed, err := number.Int64()
	return parsed, err == nil
}

func exactOpenBaoMetadataACL(document, path string) bool {
	if strings.HasPrefix(strings.TrimSpace(document), "{") {
		root := openBaoBindingEnrollmentObject([]byte(document))
		paths, _ := root["path"].(map[string]any)
		grant, _ := paths[path].(map[string]any)
		return len(root) == 1 && len(paths) == 1 && len(grant) == 1 && openBaoBindingExactlyPolicy(grant["capabilities"], "read")
	}
	var lexer scanner.Scanner
	lexer.Init(strings.NewReader(document))
	lexer.Mode = scanner.ScanIdents | scanner.ScanStrings | scanner.ScanComments | scanner.SkipComments
	lexer.Error = func(*scanner.Scanner, string) {}
	for _, expected := range []string{"path", strconv.Quote(path), "{", "capabilities", "=", "[", `"read"`} {
		if lexer.Scan() == scanner.EOF || lexer.TokenText() != expected {
			return false
		}
	}
	if lexer.Scan() == ',' {
		lexer.Scan()
	}
	return lexer.TokenText() == "]" && lexer.Scan() == '}' && lexer.Scan() == scanner.EOF && lexer.ErrorCount == 0
}

func openBaoBindingEnrollmentObject(raw []byte) map[string]any {
	if !utf8.Valid(raw) {
		return nil
	}
	// JCS validates uniqueness without requiring OpenBao to emit canonical JSON.
	canonical, err := jcs.Transform(raw)
	clear(canonical)
	if err != nil {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	if decoder.Decode(&object) != nil {
		return nil
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil
	}
	return object
}
