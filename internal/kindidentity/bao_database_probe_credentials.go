// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

var databaseDataProbeToken = regexp.MustCompile("^[A-Za-z0-9._-]+$")

// BaoDatabaseDataProbeCredentialsConfig pins the broker's Environment and
// OpenBao peer. ProjectedTokenPath supplies the rotating proxy JWT for
// DatabaseDataProbeAudience. An empty KubernetesIssuer uses the Kind issuer.
type BaoDatabaseDataProbeCredentialsConfig struct {
	Scope              dborderowner.Scope
	Vault              vaultkv.Endpoint
	VaultPathPrefix    string
	RootCAs            *x509.CertPool
	ServerSPKISHA256   [sha256.Size]byte
	ProjectedTokenPath string
	KubernetesIssuer   string
}

// BaoDatabaseDataProbeCredentials obtains one-use readback tokens from the
// database parent's Kubernetes auth using only its locally projected JWT.
type BaoDatabaseDataProbeCredentials struct {
	scope           dborderowner.Scope
	vault           vaultkv.Endpoint
	vaultPathPrefix string
	serverSPKI      [sha256.Size]byte
	proxy           *databaseProxyProbeLogin
}

type databaseProxyProbeLogin struct {
	tokenPath string
	issuer    string
	audience  string
	endpoint  string
	http      *http.Client
}

func NewBaoDatabaseDataProbeCredentials(cfg BaoDatabaseDataProbeCredentialsConfig) (*BaoDatabaseDataProbeCredentials, error) {
	proxy, err := newDatabaseProxyProbeLogin(cfg, DatabaseDataProbeAudience)
	if err != nil {
		return nil, err
	}
	return &BaoDatabaseDataProbeCredentials{
		scope: cfg.Scope, vault: cfg.Vault, vaultPathPrefix: cfg.VaultPathPrefix, serverSPKI: cfg.ServerSPKISHA256, proxy: proxy,
	}, nil
}

func newDatabaseProxyProbeLogin(cfg BaoDatabaseDataProbeCredentialsConfig, audience string) (*databaseProxyProbeLogin, error) {
	origin, originErr := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	endpoint, err := url.Parse(origin)
	if cfg.KubernetesIssuer == "" {
		cfg.KubernetesIssuer = kubernetesIssuer
	}
	issuer, issuerErr := ioriclient.NormalizeOrigin(cfg.KubernetesIssuer)
	prefix := databaseBindingMount + "/data/"
	example := workloaddelivery.Reference{Path: cfg.VaultPathPrefix + "/example", Version: "1"}
	if originErr != nil || err != nil || origin != cfg.Vault.Origin ||
		!databaseDataProbeVaultMatchesScope(cfg.Vault, cfg.Scope) ||
		!strings.HasPrefix(cfg.VaultPathPrefix, prefix) || len(cfg.VaultPathPrefix) <= len(prefix) || !example.Valid() ||
		cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		!filepath.IsAbs(cfg.ProjectedTokenPath) || filepath.Clean(cfg.ProjectedTokenPath) != cfg.ProjectedTokenPath ||
		issuerErr != nil || issuer != cfg.KubernetesIssuer {
		return nil, dborderowner.ErrInvalid
	}

	client := newAPIClient(cfg.RootCAs.Clone(), endpoint.Hostname())
	client.Timeout = vaultkv.MaxOperationTime
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig.MinVersion = tls.VersionTLS13
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKISHA256 {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return &databaseProxyProbeLogin{tokenPath: cfg.ProjectedTokenPath, issuer: cfg.KubernetesIssuer, audience: audience,
		endpoint: origin + "/v1/" + databaseEnrollmentAuthPrefix + "/login", http: client,
	}, nil
}

func (s *BaoDatabaseDataProbeCredentials) Close() {
	if s != nil && s.proxy != nil {
		s.proxy.http.CloseIdleConnections()
	}
}

// ReadCredential is the readback port of OpenBaoDatabaseDataIssuerConfig. It
// selects the Kubernetes role from the exact pinned native resource and
// rereads the projected file for each login.
func (s *BaoDatabaseDataProbeCredentials) ReadCredential(ctx context.Context, probe dborderowner.OpenBaoDatabaseDataProbe) (
	dborderowner.OpenBaoBindingEnrollmentCredential, error,
) {
	var none dborderowner.OpenBaoBindingEnrollmentCredential
	pin := probe.Pin
	if s == nil || s.proxy == nil || ctx == nil || ctx.Err() != nil ||
		pin.Scope != s.scope || pin.Vault != s.vault || pin.ServerSPKISHA256 != s.serverSPKI ||
		pin.Path != s.vaultPathPrefix+"/"+pin.Enrollment.SourceID {
		return none, dborderowner.ErrUnavailable
	}
	routes, err := databaseDataProbeRoutes(pin)
	if err == nil {
		for _, route := range routes {
			if route.vault == probe.Vault && route.path == probe.Path {
				return s.proxy.login(ctx, route.roleName(pin), route, 1)
			}
		}
	}
	return none, dborderowner.ErrUnavailable
}

func (s *databaseProxyProbeLogin) readJWT() (string, string, error) {
	raw, err := readProjected(s.tokenPath)
	defer clear(raw)
	if err != nil {
		return "", "", dborderowner.ErrUnavailable
	}
	token := strings.TrimSpace(string(raw))
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	if err != nil || actor.Namespace != databaseDataProbeNamespace || actor.ServiceAccount != databaseDataProbeServiceAccount ||
		!jwsv1.ValidJTI(actor.UID) {
		return "", "", dborderowner.ErrUnavailable
	}
	_, payload, _ := strings.Cut(token, ".")
	payload, _, _ = strings.Cut(payload, ".")
	claimsJSON, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	defer clear(claimsJSON)
	if err != nil {
		return "", "", dborderowner.ErrUnavailable
	}
	claims, err := nativecreate.DecodeObject(claimsJSON)
	now := time.Now()
	iat, nbf, exp := databaseTokenInteger(claims["iat"]), databaseTokenInteger(claims["nbf"]), databaseTokenInteger(claims["exp"])
	if err != nil || claims["iss"] != s.issuer || !databaseTokenAudience(claims["aud"], s.audience) || iat <= 0 ||
		nbf < iat || nbf > now.Add(databaseKubernetesClockSkew).Unix() || exp <= nbf || exp <= now.Unix() {
		return "", "", dborderowner.ErrUnavailable
	}
	return token, actor.UID, nil
}

func (s *databaseProxyProbeLogin) login(ctx context.Context, role string, route databaseDataProbeRoute, uses int) (
	dborderowner.OpenBaoBindingEnrollmentCredential, error,
) {
	var none dborderowner.OpenBaoBindingEnrollmentCredential
	jwt, accountUID, err := s.readJWT()
	if err != nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	payload, err := json.Marshal(map[string]string{"role": role, "jwt": jwt})
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	defer clear(payload)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(payload))
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	started := time.Now()
	response, err := s.http.Do(request)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || media != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > maxJSON {
		return none, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxJSON+1))
	defer clear(raw)
	if err != nil || len(raw) > maxJSON || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	token, ttl, ok := decodeDatabaseProxyProbeLogin(raw, role, accountUID, uses)
	expires := started.Add(ttl)
	if !ok || !time.Now().Before(expires) || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	return dborderowner.OpenBaoBindingEnrollmentCredential{Vault: route.vault, Path: route.path, Token: token, ExpiresAt: expires}, nil
}

func decodeDatabaseProxyProbeLogin(raw []byte, role, accountUID string, uses int) (string, time.Duration, bool) {
	actor := FoundationRole{Name: role, Namespace: databaseDataProbeNamespace, ServiceAccount: databaseDataProbeServiceAccount}
	return decodeDatabaseProbeServiceLogin(raw, actor, accountUID, uses, databaseDataProbeTokenTTL)
}

func decodeDatabaseProbeServiceLogin(raw []byte, actor FoundationRole, accountUID string, uses int, ttl time.Duration) (string, time.Duration, bool) {
	reply, err := nativecreate.DecodeObject(raw)
	auth, _ := reply["auth"].(map[string]any)
	metadata, _ := auth["metadata"].(map[string]any)
	token, _ := auth["client_token"].(string)
	accessor, _ := auth["accessor"].(string)
	entity, _ := auth["entity_id"].(string)
	seconds := databaseTokenInteger(auth["lease_duration"])
	_, hasRenewable := auth["renewable"].(bool)
	external, externalMap := auth["external_namespace_policies"].(map[string]any)
	if err != nil || reply["wrap_info"] != nil || reply["errors"] != nil || reply["data"] != nil ||
		(reply["mount_type"] != nil && reply["mount_type"] != "kubernetes") || !databaseDataEmptyArray(reply["warnings"]) ||
		len(token) > 16<<10 || !databaseDataProbeToken.MatchString(token) ||
		len(accessor) > 128 || !databaseDataProbeToken.MatchString(accessor) || accessor == token || !jwsv1.ValidID(entity) ||
		seconds <= 0 || seconds > int64(ttl/time.Second) ||
		auth["token_type"] != "service" || auth["num_uses"] != json.Number(strconv.Itoa(uses)) || auth["orphan"] != true || !hasRenewable ||
		(auth["external_namespace_policies"] != nil && (!externalMap || len(external) != 0)) ||
		auth["mfa_requirement"] != nil || !baoAuditSingleton(auth["policies"], actor.Name) || !baoAuditSingleton(auth["token_policies"], actor.Name) ||
		!databaseDataEmptyArray(auth["identity_policies"]) || metadata["role"] != actor.Name || metadata["service_account_name"] != actor.ServiceAccount ||
		metadata["service_account_namespace"] != actor.Namespace || metadata["service_account_uid"] != accountUID {
		return "", 0, false
	}
	return token, time.Duration(seconds) * time.Second, true
}
