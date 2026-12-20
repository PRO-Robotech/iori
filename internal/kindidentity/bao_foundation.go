// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

var errFoundationNotReady = errors.New("OpenBao platform KV configuration is not readable (HTTP 400)")

// OpenBao KV v2 performs a background upgrade on mount, even on a new
// volume. It can return 400 during this window. Poll only the read, perform
// the write once and confirm the setting before granting any application role.
func (b baoClient) requirePlatformCAS(ctx context.Context, token string, body []byte) error {
	wait, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	read := func(ctx context.Context) (bool, error) {
		var cfg struct {
			Data struct {
				Required *bool `json:"cas_required"`
			} `json:"data"`
		}
		if err := b.call(ctx, http.MethodGet, FoundationKVConfigPath, token, nil, &cfg); err != nil {
			return false, err
		}
		if cfg.Data.Required == nil {
			return false, errors.New("OpenBao KV v2 did not declare CAS support")
		}
		return *cfg.Data.Required, nil
	}
	for {
		required, err := read(wait)
		if err == nil {
			if required {
				return nil
			}
			break
		}
		if !errors.Is(err, errFoundationNotReady) {
			return err
		}
		select {
		case <-wait.Done():
			return errors.Join(err, wait.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
	writeErr := b.call(ctx, http.MethodPost, FoundationKVConfigPath, token, body, nil)
	required, err := read(ctx)
	if err != nil || !required {
		return errors.Join(errors.New("could not confirm OpenBao KV v2 CAS enforcement"), writeErr, err)
	}
	return nil
}

const (
	FoundationAuthMount            = "k8s-kind"
	FoundationKubernetesHost       = "https://kubernetes.default.svc:443"
	FoundationKubernetesConfigPath = "auth/" + FoundationAuthMount + "/config"
	FoundationKubernetesRolePrefix = "auth/" + FoundationAuthMount + "/role/"
	FoundationKVConfigPath         = platformsecrets.Mount + "/config"
	FoundationTokenTTLSeconds      = 300
	FoundationTokenType            = "batch"
	FoundationTokenAliasSource     = "serviceaccount_uid"
)

type FoundationRole struct {
	Name           string
	Namespace      string
	ServiceAccount string
}

func (role FoundationRole) Audience() string { return "iori://kind/" + role.Name }
func (role FoundationRole) Path() string     { return FoundationKubernetesRolePrefix + role.Name }

type FoundationConsumer struct {
	Reader      FoundationRole
	Initializer FoundationRole
	Keys        []platformsecrets.Key
}

type FoundationKeyReader struct {
	Role FoundationRole
	Keys []platformsecrets.Key
}

func FoundationConsumers() []FoundationConsumer {
	return []FoundationConsumer{
		foundationConsumer("prt-iori", "iori-api",
			platformsecrets.IoriPreconditions, platformsecrets.IoriCursors, platformsecrets.IoriVaultDigests,
			platformsecrets.IoriCLISession, platformsecrets.IoriVaultRouteBody),
		foundationConsumer("prt-kaname", "kaname",
			platformsecrets.KanameJWKSEncryption, platformsecrets.KanameSecondFactorEncryption, platformsecrets.KanameMailCodes),
		foundationConsumer("prt-envoy", "envoy-gateway", platformsecrets.EnvoyOIDCHMAC),
	}
}

// The file-rendering init Agent only receives keys that are projected to
// files. The private Agent reads the mail-code key on demand over its socket.
func (consumer FoundationConsumer) templateKeys() []platformsecrets.Key {
	keys := make([]platformsecrets.Key, 0, len(consumer.Keys))
	for _, key := range consumer.Keys {
		if key != platformsecrets.KanameMailCodes {
			keys = append(keys, key)
		}
	}
	return keys
}

func foundationConsumerRoles() []FoundationRole {
	var roles []FoundationRole
	for _, consumer := range FoundationConsumers() {
		roles = append(roles, consumer.Reader, consumer.Initializer)
	}
	return roles
}

func foundationConsumer(namespace, serviceAccount string, keys ...platformsecrets.Key) FoundationConsumer {
	service := strings.TrimPrefix(namespace, "prt-")
	return FoundationConsumer{
		Reader:      FoundationRole{Name: service + "-reader", Namespace: namespace, ServiceAccount: serviceAccount},
		Initializer: FoundationRole{Name: service + "-initializer", Namespace: namespace, ServiceAccount: serviceAccount + "-initializer"},
		Keys:        keys,
	}
}

func FoundationProxyReader() FoundationKeyReader {
	return FoundationKeyReader{
		Role: FoundationRole{Name: "iori-proxy-reader", Namespace: "prt-iori", ServiceAccount: "iori-proxy"},
		Keys: []platformsecrets.Key{platformsecrets.IoriVaultRouteBody},
	}
}

func FoundationAuditor() FoundationRole {
	const name = "openbao-platform-controller"
	return FoundationRole{Name: name, Namespace: "prt-openbao", ServiceAccount: name}
}

func foundationRoleWriter() FoundationRole {
	auditor := FoundationAuditor()
	return FoundationRole{Name: "openbao-platform-role-writer", Namespace: auditor.Namespace, ServiceAccount: auditor.ServiceAccount}
}

func foundationOAuthInitializer() FoundationRole {
	const name = "iori-oauth-initializer"
	return FoundationRole{Name: name, Namespace: "prt-iori", ServiceAccount: "kacho-iori-gateway"}
}

func foundationKanameSigning() FoundationRole {
	return FoundationRole{Name: "kaname-signing", Namespace: "prt-kaname", ServiceAccount: "kaname"}
}

func foundationD5LeaseKeyInitializer() FoundationRole {
	const name = "iori-d5-lease-key-initializer"
	return FoundationRole{Name: name, Namespace: "prt-iori", ServiceAccount: name}
}

func foundationD5LeaseSigner() FoundationRole {
	return FoundationRole{Name: "iori-d5-lease-signer", Namespace: "prt-iori", ServiceAccount: "iori-openbao-binding-lease"}
}

// The isolated gateway initializer registers each client once. The API can read the
// result, but cannot reserve an enrollment, inspect metadata or write it.
func foundationOAuthRules(initialize bool) []foundationACLRule {
	var rules []foundationACLRule
	for _, purpose := range []string{"primary", "registration", "vault"} {
		base := "prt-iori/cli-oauth/" + purpose + "/v1/"
		if !initialize {
			rules = append(rules, foundationACLRule{path: platformsecrets.Mount + "/data/" + base + "credentials"})
			continue
		}
		for _, suffix := range []string{"claim", "credentials"} {
			rules = append(rules,
				foundationACLRule{path: platformsecrets.Mount + "/data/" + base + suffix, capabilities: foundationCreateRead},
				foundationACLRule{path: platformsecrets.Mount + "/metadata/" + base + suffix},
			)
		}
	}
	return rules
}

type foundationRoleConfig struct {
	Names                []string `json:"bound_service_account_names"`
	Namespaces           []string `json:"bound_service_account_namespaces"`
	Audience             string   `json:"audience"`
	AliasNameSource      string   `json:"alias_name_source"`
	TokenPolicies        []string `json:"token_policies"`
	TokenNoDefaultPolicy bool     `json:"token_no_default_policy"`
	TokenTTL             int      `json:"token_ttl"`
	TokenMaxTTL          int      `json:"token_max_ttl"`
	TokenType            string   `json:"token_type"`
}

type foundationWrite struct {
	path string
	data any
}

const (
	foundationRead       = `"read"`
	foundationCreateRead = `"create", "read"`
	foundationUpdate     = `"update"`
)

type foundationACLRule struct {
	path         string
	capabilities string
}

func foundationPlan(kubernetesCA string, profile kindPKIProfile) ([]baoRequest, error) {
	return installationFoundationPlan(kubernetesCA, profile, false)
}

func installationFoundationPlan(kubernetesCA string, profile kindPKIProfile, nativeJobSigning bool) ([]baoRequest, error) {
	if _, err := openBaoCARoots([]byte(kubernetesCA), time.Now()); err != nil {
		return nil, fmt.Errorf("invalid Kubernetes trust for OpenBao: %w", err)
	}
	writes := []foundationWrite{
		{"sys/auth/" + FoundationAuthMount, map[string]string{"type": "kubernetes"}},
		// Use the same public trust as the hook. OpenBao rereads its own
		// rotating reviewer token instead of persisting a JWT in the config.
		{FoundationKubernetesConfigPath, map[string]any{
			"kubernetes_host":      FoundationKubernetesHost,
			"kubernetes_ca_cert":   kubernetesCA,
			"disable_local_ca_jwt": false,
		}},
		{"sys/mounts/" + platformsecrets.Mount, map[string]any{
			"type": "kv", "options": map[string]string{"version": "2"},
		}},
		{FoundationKVConfigPath, map[string]bool{"cas_required": true}},
	}

	auditRules := []foundationACLRule{{path: FoundationKVConfigPath}}
	for _, consumer := range FoundationConsumers() {
		readerRules, err := foundationSecretRules(consumer.Reader, consumer.templateKeys(), false)
		if err != nil {
			return nil, err
		}
		initializerRules, err := foundationSecretRules(consumer.Initializer, consumer.Keys, true)
		if err != nil {
			return nil, err
		}
		if consumer.Reader.Name == "iori-reader" {
			readerRules = append(readerRules, foundationOAuthRules(false)...)
		}
		writes = append(writes, foundationRolePolicyWrite(consumer.Reader, readerRules))
		writes = append(writes, foundationRolePolicyWrite(consumer.Initializer, initializerRules))
		auditRules = append(auditRules,
			foundationACLRule{path: consumer.Reader.Path()},
			foundationACLRule{path: consumer.Initializer.Path()},
		)
	}

	proxy := FoundationProxyReader()
	proxyRules, err := foundationSecretRules(proxy.Role, proxy.Keys, false)
	if err != nil {
		return nil, err
	}
	writes = append(writes, foundationRoleWrites(proxy.Role, proxyRules)...)
	auditRules = append(auditRules, foundationACLRule{path: proxy.Role.Path()})
	oauth := foundationOAuthInitializer()
	writes = append(writes, foundationRoleWrites(oauth, foundationOAuthRules(true))...)
	auditRules = append(auditRules, foundationACLRule{path: oauth.Path()})
	// Signing records remain immutable. TOTP generations and operation keys
	// can be retired, keeping metadata to prevent a delayed CAS-zero write
	// from recreating a previously destroyed version.
	signing := foundationKanameSigning()
	private, err := foundationSecretRules(signing, []platformsecrets.Key{platformsecrets.KanameMailCodes}, false)
	if err != nil {
		return nil, err
	}
	private = append(private, []foundationACLRule{
		{path: platformsecrets.Mount + "/data/prt-kaname/signing/+", capabilities: foundationCreateRead},
		{path: platformsecrets.Mount + "/data/prt-kaname/totp/+", capabilities: foundationCreateRead},
		{path: platformsecrets.Mount + "/metadata/prt-kaname/totp/+"},
		{path: platformsecrets.Mount + "/destroy/prt-kaname/totp/+", capabilities: foundationUpdate},
		{path: platformsecrets.Mount + "/data/prt-kaname/operation-keys/+", capabilities: foundationCreateRead},
		{path: platformsecrets.Mount + "/metadata/prt-kaname/operation-keys/+"},
		{path: platformsecrets.Mount + "/destroy/prt-kaname/operation-keys/+", capabilities: foundationUpdate},
	}...)
	writes = append(writes, foundationRoleWrites(signing, private)...)
	auditRules = append(auditRules, foundationACLRule{path: signing.Path()})
	auditRules = append(auditRules, foundationACLRule{path: authorizationControllerRole().Path()})
	for _, role := range profile.installationRoles(nativeJobSigning) {
		auditRules = append(auditRules, foundationACLRule{path: FoundationKubernetesRolePrefix + "bao-" + role.name})
	}
	if nativeJobSigning {
		role := nativeJobSigningRole()
		auditRules = append(auditRules, foundationACLRule{path: role.Path()}, foundationACLRule{path: nativeJobPublicPath})
		writes = append(writes, foundationRoleWrites(role, []foundationACLRule{{path: nativeJobSigningPath}})...)
	}
	if profile == databaseKindPKIProfile {
		writes = append(writes, databaseV2FoundationMaterials(nativeJobSigning)...)
		for _, reader := range databaseV2MaterialReaders {
			auditRules = append(auditRules, foundationACLRule{path: reader.role.Path()})
		}
		hashPolicy, err := databaseBindingAuditHashPolicy()
		if err != nil {
			return nil, err
		}
		auditRules = append(auditRules, foundationACLRule{path: foundationD5LeaseKeyInitializer().Path()},
			foundationACLRule{path: foundationD5LeaseSigner().Path()},
			foundationACLRule{path: dbordereffect.OpenBaoAuditDevicesPath, capabilities: `"read", "sudo"`},
			foundationACLRule{path: dbordereffect.OpenBaoEffectAuditHeaderPath(), capabilities: `"read", "sudo"`})
		profile, _ := databaseCurrentBindingProfileFor(DatabaseCurrentBindingAudit)
		for _, role := range [...]FoundationRole{databaseBindingAuditHashIdentity(), profile.identity} {
			policyPath := "sys/policies/acl/" + role.Name
			writes = append(writes, foundationWrite{policyPath, map[string]string{"policy": hashPolicy}})
			auditRules = append(auditRules, foundationACLRule{path: policyPath}, foundationACLRule{path: role.Path()})
		}
	}
	writer := foundationRoleWriter()
	writerPolicy, err := foundationRoleWriterPolicy(writer, profile)
	if err != nil {
		return nil, err
	}
	writes = append(writes, writerPolicy, foundationAuthRoleWrite(writer))
	writes = append(writes, foundationRoleWrites(FoundationAuditor(), auditRules)...)

	if profile == fullKindPKIProfile || profile == databaseKindPKIProfile {
		type leaseRole struct {
			role       FoundationRole
			keys       []platformsecrets.Key
			initialize bool
		}
		leaseRoles := []leaseRole{
			{foundationD5LeaseKeyInitializer(),
				[]platformsecrets.Key{platformsecrets.IoriD5LeaseSeed, platformsecrets.IoriD5LeasePublic}, true},
			{foundationD5LeaseSigner(),
				[]platformsecrets.Key{platformsecrets.IoriD5LeaseSeed}, false},
		}
		if profile == fullKindPKIProfile {
			leaseRoles = append(leaseRoles, leaseRole{
				FoundationRole{"iori-d5-lease-public-reader", "prt-iori", "iori-database-reference-owner"},
				[]platformsecrets.Key{platformsecrets.IoriD5LeasePublic}, false,
			})
		}
		for _, d5 := range leaseRoles {
			rules, err := foundationSecretRules(d5.role, d5.keys, d5.initialize)
			if err != nil {
				return nil, err
			}
			writes = append(writes, foundationRoleWrites(d5.role, rules)...)
		}
	}

	plan := make([]baoRequest, 0, len(writes))
	for _, write := range writes {
		payload, err := json.Marshal(write.data)
		if err != nil {
			return nil, fmt.Errorf("encode OpenBao foundation request for %s: %w", write.path, err)
		}
		plan = append(plan, baoRequest{Path: write.path, Data: payload})
	}
	return plan, nil
}

var foundationRelativeKey = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*/v1$`)

func foundationSecretRules(role FoundationRole, keys []platformsecrets.Key, initialize bool) ([]foundationACLRule, error) {
	var rules []foundationACLRule
	capabilities := foundationRead
	if initialize {
		capabilities = foundationCreateRead
	}
	for _, key := range keys {
		path, ok := key.Path()
		relative, sameNamespace := strings.CutPrefix(path, role.Namespace+"/")
		if !ok || !sameNamespace || !foundationRelativeKey.MatchString(relative) {
			return nil, fmt.Errorf("invalid platform key %q for OpenBao role %s", key, role.Name)
		}
		rules = append(rules, foundationACLRule{path: platformsecrets.Mount + "/data/" + path, capabilities: capabilities})
		if initialize {
			rules = append(rules, foundationACLRule{path: platformsecrets.Mount + "/metadata/" + path})
		}
	}
	return rules, nil
}

func foundationRoleWrites(role FoundationRole, rules []foundationACLRule) []foundationWrite {
	return []foundationWrite{foundationRolePolicyWrite(role, rules), foundationAuthRoleWrite(role)}
}

func foundationRolePolicyWrite(role FoundationRole, rules []foundationACLRule) foundationWrite {
	var policy strings.Builder
	for _, rule := range rules {
		capabilities := rule.capabilities
		if capabilities == "" {
			capabilities = foundationRead
		}
		fmt.Fprintf(&policy, "path %q { capabilities = [%s] }\n", rule.path, capabilities)
	}

	return foundationWrite{"sys/policies/acl/" + role.Name, map[string]string{"policy": policy.String()}}
}

func foundationAuthRoleWrite(role FoundationRole) foundationWrite {
	return foundationWrite{role.Path(), foundationRoleConfig{
		Names:                []string{role.ServiceAccount},
		Namespaces:           []string{role.Namespace},
		Audience:             role.Audience(),
		AliasNameSource:      FoundationTokenAliasSource,
		TokenPolicies:        []string{role.Name},
		TokenNoDefaultPolicy: true,
		TokenTTL:             FoundationTokenTTLSeconds,
		TokenMaxTTL:          FoundationTokenTTLSeconds,
		TokenType:            FoundationTokenType,
	}}
}

// OpenBao checks ACL parameters before the auth backend converts singleton
// strings to lists and parses durations and booleans. Using strings on the
// wire makes each permitted value an exact ACL match.
func foundationRoleCreateParameters(role FoundationRole) map[string]string {
	ttl := strconv.Itoa(FoundationTokenTTLSeconds) + "s"
	return map[string]string{
		"bound_service_account_names":      role.ServiceAccount,
		"bound_service_account_namespaces": role.Namespace,
		"audience":                         role.Audience(),
		"alias_name_source":                FoundationTokenAliasSource,
		"token_policies":                   role.Name,
		"token_no_default_policy":          "true",
		"token_ttl":                        ttl,
		"token_max_ttl":                    ttl,
		"token_type":                       FoundationTokenType,
	}
}

func foundationRoleWritesAllowed(profile kindPKIProfile) map[string]map[string]string {
	paths := make(map[string]map[string]string)
	for _, role := range foundationConsumerRoles() {
		paths[role.Path()] = foundationRoleCreateParameters(role)
	}
	if profile == databaseKindPKIProfile {
		paths[databaseBindingAuditHashIdentity().Path()] = databaseBindingAuditHashParameters()
		audit, _ := databaseCurrentBindingProfileFor(DatabaseCurrentBindingAudit)
		paths[audit.identity.Path()] = audit.parameters(audit.identity.Name)
	}
	return paths
}

func foundationRoleWriterPolicy(writer FoundationRole, profile kindPKIProfile) (foundationWrite, error) {
	type createRule struct {
		Capabilities []string            `json:"capabilities"`
		Required     []string            `json:"required_parameters"`
		Allowed      map[string][]string `json:"allowed_parameters"`
	}
	paths := make(map[string]createRule)
	for path, parameters := range foundationRoleWritesAllowed(profile) {
		allowed := make(map[string][]string, len(parameters))
		for name, value := range parameters {
			allowed[name] = []string{value}
		}
		paths[path] = createRule{[]string{"create"}, slices.Sorted(maps.Keys(parameters)), allowed}
	}
	policy, err := json.Marshal(map[string]any{"path": paths})
	if err != nil {
		return foundationWrite{}, fmt.Errorf("encode OpenBao role writer ACL: %w", err)
	}
	return foundationWrite{"sys/policies/acl/" + writer.Name, map[string]string{"policy": string(policy)}}, nil
}
