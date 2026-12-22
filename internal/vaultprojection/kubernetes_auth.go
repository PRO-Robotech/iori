// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	openBaoKubernetesMount                = "k8s-kind"
	openBaoKubernetesNamespace            = "prt-iori"
	openBaoKubernetesIssuer               = "https://kubernetes.default.svc.cluster.local"
	openBaoKubernetesProofServiceAccount  = "iori-api"
	openBaoKubernetesWriterServiceAccount = "iori-vault-projection-reconcile"
	maxOpenBaoKubernetesJWT               = 16 << 10
	openBaoKubernetesClockSkew            = 30 * time.Second
)

var openBaoKubernetesJWT = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// OpenBaoKubernetesAuth pins the installed Kubernetes mount and the two
// audience-specific projections of one Pod's ServiceAccount. ReadProjectedToken
// must safely reopen the current kubelet projection and return owned bytes.
// The same CA and server key authenticate login and all metadata requests.
type OpenBaoKubernetesAuth struct {
	AuthMount          string
	ServerSPKISHA256   [sha256.Size]byte
	Metadata           OpenBaoKubernetesRole
	ProfileRead        OpenBaoKubernetesRole
	ReadProjectedToken func(path string, limit int) ([]byte, error)
}

type OpenBaoKubernetesRole struct {
	Role                    string
	Policy                  string
	Audience                string
	TokenFile               string
	ServiceAccountName      string
	ServiceAccountNamespace string
}

type openBaoKubernetesCredentials struct {
	loginURL, namespace string
	http                *http.Client
	readProjectedToken  func(string, int) ([]byte, error)
	roles               [2]OpenBaoKubernetesRole
	sessions            *openBaoKubernetesState
}

type openBaoKubernetesPod struct {
	accountUID, podUID string
}

type openBaoKubernetesLease struct {
	openBaoMetadataLease
	pod    openBaoKubernetesPod
	jwtSum [sha256.Size]byte
}

func newOpenBaoKubernetesCredentials(cfg VaultMetadataConfig, trust *tls.Config, timeout time.Duration) (*openBaoKubernetesCredentials, error) {
	auth := cfg.KubernetesAuth
	if cfg.OpenBao == nil || cfg.Token != "" || cfg.ProfileReadToken != "" || cfg.CertificateAuth != nil ||
		auth.AuthMount != openBaoKubernetesMount || auth.AuthMount == cfg.OpenBao.AuthMount || auth.ReadProjectedToken == nil ||
		auth.ServerSPKISHA256 == ([sha256.Size]byte{}) || auth.Metadata.TokenFile == auth.ProfileRead.TokenFile {
		return nil, errVaultMetadataConfig
	}
	var rolePrefix string
	switch auth.Metadata.ServiceAccountName {
	case openBaoKubernetesProofServiceAccount:
		rolePrefix = "iori-projection-proof-"
	case openBaoKubernetesWriterServiceAccount:
		rolePrefix = "iori-projection-reconcile-"
	default:
		return nil, errVaultMetadataConfig
	}
	roles := [2]OpenBaoKubernetesRole{auth.Metadata, auth.ProfileRead}
	for purpose, suffix := range [2]string{"metadata", "profile"} {
		role := roles[purpose]
		name := rolePrefix + suffix
		if role.Role != name || role.Policy != name || role.Audience != "vault://"+openBaoKubernetesNamespace+"/"+name ||
			role.ServiceAccountName != auth.Metadata.ServiceAccountName || role.ServiceAccountNamespace != openBaoKubernetesNamespace ||
			len(role.TokenFile) <= 1 || !filepath.IsAbs(role.TokenFile) || filepath.Clean(role.TokenFile) != role.TokenFile ||
			strings.ContainsRune(role.TokenFile, 0) {
			return nil, errVaultMetadataConfig
		}
	}
	return &openBaoKubernetesCredentials{
		loginURL:  strings.TrimSuffix(cfg.Endpoint.Origin, "/") + "/v1/auth/" + auth.AuthMount + "/login",
		namespace: cfg.Endpoint.Namespace, http: newVaultMetadataHTTPClient(trust, timeout),
		readProjectedToken: auth.ReadProjectedToken, roles: roles, sessions: newOpenBaoKubernetesState(),
	}, nil
}

func (c *openBaoKubernetesCredentials) close() {
	c.http.CloseIdleConnections()
}

func (c *openBaoKubernetesCredentials) token(ctx context.Context, purpose vaultMetadataPurpose) (string, error) {
	state := c.sessions
	if err := state.login[purpose].Acquire(ctx, 1); err != nil {
		return "", errVaultMetadataIO
	}
	defer state.login[purpose].Release(1)
	if ctx.Err() != nil {
		return "", errVaultMetadataIO
	}
	role := c.roles[purpose]
	raw, err := c.readProjectedToken(role.TokenFile, maxOpenBaoKubernetesJWT)
	defer clear(raw)
	now := time.Now()
	if err != nil || len(raw) > maxOpenBaoKubernetesJWT || ctx.Err() != nil {
		state.invalidate(purpose, "")
		return "", errVaultMetadataIO
	}
	jwt := bytes.TrimSpace(raw)
	pod, jwtExpiry, ok := role.projectedJWT(jwt, now)
	if !ok {
		state.invalidate(purpose, "")
		return "", errVaultMetadataIO
	}
	jwtSum := sha256.Sum256(jwt)
	state.mu.Lock()
	lease := state.leases[purpose]
	if lease.jwtSum == jwtSum && now.Add(openBaoRefreshBefore).Before(lease.expiresAt) {
		state.mu.Unlock()
		return lease.token, nil
	}
	state.leases[purpose] = openBaoKubernetesLease{}
	other := state.leases[1-purpose]
	state.mu.Unlock()
	if now.Before(other.expiresAt) && other.pod != pod {
		return "", errVaultMetadataIO
	}

	lease, err = c.authenticate(ctx, role, jwt, jwtExpiry, pod)
	if err != nil {
		return "", err
	}
	lease.jwtSum = jwtSum
	return state.store(purpose, lease)
}

func (c *openBaoKubernetesCredentials) invalidate(_ context.Context, purpose vaultMetadataPurpose, token string) {
	c.sessions.invalidate(purpose, token)
}

// These checks bind the credential to its projected audience, Pod and role
// before forwarding it. OpenBao's Kubernetes TokenReview authenticates it.
func (r OpenBaoKubernetesRole) projectedJWT(jwt []byte, now time.Time) (openBaoKubernetesPod, time.Time, bool) {
	if !openBaoKubernetesJWT.Match(jwt) {
		return openBaoKubernetesPod{}, time.Time{}, false
	}
	_, encoded, _ := bytes.Cut(jwt, []byte("."))
	encoded, _, _ = bytes.Cut(encoded, []byte("."))
	raw := make([]byte, base64.RawURLEncoding.DecodedLen(len(encoded)))
	defer clear(raw)
	n, err := base64.RawURLEncoding.Strict().Decode(raw, encoded)
	if err != nil {
		return openBaoKubernetesPod{}, time.Time{}, false
	}
	claims, err := nativecreate.DecodeObject(raw[:n])
	issued, notBefore, expiry := openBaoJSONInteger(claims["iat"]), openBaoJSONInteger(claims["nbf"]), openBaoJSONInteger(claims["exp"])
	latest := now.Add(openBaoKubernetesClockSkew).Unix()
	subject := "system:serviceaccount:" + r.ServiceAccountNamespace + ":" + r.ServiceAccountName
	if err != nil || claims["iss"] != openBaoKubernetesIssuer || claims["sub"] != subject ||
		!openBaoJSONStringSingleton(claims["aud"], r.Audience) || issued <= 0 || issued > latest || notBefore < issued ||
		notBefore > latest || expiry <= now.Unix() || expiry <= notBefore || expiry > jwsv1.MaxSafeEpoch {
		return openBaoKubernetesPod{}, time.Time{}, false
	}
	kube, _ := claims["kubernetes.io"].(map[string]any)
	account, _ := kube["serviceaccount"].(map[string]any)
	pod, _ := kube["pod"].(map[string]any)
	accountUID, _ := account["uid"].(string)
	podUID, _ := pod["uid"].(string)
	podName, _ := pod["name"].(string)
	if kube["namespace"] != r.ServiceAccountNamespace || account["name"] != r.ServiceAccountName ||
		!openBaoLoginID(accountUID) || !openBaoLoginID(podUID) || podName == "" {
		return openBaoKubernetesPod{}, time.Time{}, false
	}
	return openBaoKubernetesPod{accountUID: accountUID, podUID: podUID}, time.Unix(expiry, 0), true
}

func (c *openBaoKubernetesCredentials) authenticate(ctx context.Context, role OpenBaoKubernetesRole, jwt []byte,
	jwtExpiry time.Time, pod openBaoKubernetesPod,
) (openBaoKubernetesLease, error) {
	ctx, cancel := context.WithDeadline(ctx, jwtExpiry)
	defer cancel()
	body, err := json.Marshal(map[string]string{"role": role.Role, "jwt": string(jwt)})
	defer clear(body)
	if err != nil || ctx.Err() != nil {
		return openBaoKubernetesLease{}, errVaultMetadataIO
	}
	started := time.Now()
	raw, err := openBaoLogin(ctx, c.http, c.loginURL, c.namespace, body)
	defer clear(raw)
	if err != nil {
		return openBaoKubernetesLease{}, err
	}
	token, ttl := role.decodeToken(raw, pod.accountUID)
	expiresAt := started.Add(ttl)
	if jwtExpiry.Before(expiresAt) {
		expiresAt = jwtExpiry
	}
	if token == "" || ctx.Err() != nil || !time.Now().Before(expiresAt) {
		return openBaoKubernetesLease{}, errVaultMetadataIO
	}
	return openBaoKubernetesLease{openBaoMetadataLease: openBaoMetadataLease{token: token, expiresAt: expiresAt}, pod: pod}, nil
}

func (r OpenBaoKubernetesRole) decodeToken(raw []byte, accountUID string) (string, time.Duration) {
	root, err := nativecreate.DecodeObject(raw)
	requestID, _ := root["request_id"].(string)
	if err != nil || !openBaoLoginID(requestID) || root["lease_id"] != "" || root["lease_duration"] != json.Number("0") ||
		root["renewable"] != false || root["errors"] != nil || root["data"] != nil || root["wrap_info"] != nil ||
		!openBaoJSONEmptyArray(root["warnings"]) || (root["mount_type"] != nil && root["mount_type"] != "kubernetes") {
		return "", 0
	}
	auth, _ := root["auth"].(map[string]any)
	token, _ := auth["client_token"].(string)
	accessor, _ := auth["accessor"].(string)
	entity, _ := auth["entity_id"].(string)
	_, hasRenewable := auth["renewable"].(bool)
	seconds := openBaoJSONInteger(auth["lease_duration"])
	externalPolicies, hasExternal := auth["external_namespace_policies"].(map[string]any)
	metadata, _ := auth["metadata"].(map[string]any)
	if !validVaultMetadataToken(token) || (!strings.HasPrefix(token, "hvs.") && !strings.HasPrefix(token, "s.")) ||
		!validVaultMetadataToken(accessor) || len(accessor) > 128 || accessor == token || !openBaoLoginID(entity) ||
		seconds <= 0 || seconds > int64(maxOpenBaoMetadataLease/time.Second) || !hasRenewable || auth["token_type"] != "service" ||
		auth["orphan"] != true || auth["num_uses"] != json.Number("0") || auth["mfa_requirement"] != nil ||
		(auth["external_namespace_policies"] != nil && (!hasExternal || len(externalPolicies) != 0)) ||
		!openBaoJSONStringSingleton(auth["policies"], r.Policy) || !openBaoJSONStringSingleton(auth["token_policies"], r.Policy) ||
		!openBaoJSONEmptyArray(auth["identity_policies"]) || metadata["role"] != r.Role || metadata["service_account_uid"] != accountUID ||
		metadata["service_account_name"] != r.ServiceAccountName || metadata["service_account_namespace"] != r.ServiceAccountNamespace {
		return "", 0
	}
	return token, time.Duration(seconds) * time.Second
}

func openBaoJSONInteger(value any) int64 {
	number, _ := value.(json.Number)
	integer, err := number.Int64()
	if err != nil {
		return 0
	}
	return integer
}

func openBaoJSONStringSingleton(value any, expected string) bool {
	items, _ := value.([]any)
	return len(items) == 1 && items[0] == expected
}

func openBaoJSONEmptyArray(value any) bool {
	items, ok := value.([]any)
	return value == nil || (ok && len(items) == 0)
}
