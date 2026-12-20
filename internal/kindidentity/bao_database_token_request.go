// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	// The Kubernetes API requires TokenRequest lifetimes of at least 600s.
	databaseKubernetesTokenLifetime = 600
	databaseKubernetesClockSkew     = 30 * time.Second
	databaseTokenRequestVersion     = "authentication.k8s.io/v1"
)

var (
	databaseTokenPodLabel         = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	errDatabaseKubernetesToken    = errors.New("invalid Kubernetes credential for OpenBao database enrollment")
	errDatabaseKubernetesAudience = errors.New("Kubernetes audience is outside this OpenBao database enrollment")
)

// BaoDatabaseEnrollmentTokenSourceConfig pins the Kubernetes API and the
// platform controller Pod. The token paths identify separate projected files.
// Empty origin, issuer and API audience use the installed Kind values.
type BaoDatabaseEnrollmentTokenSourceConfig struct {
	KubernetesOrigin, KubernetesIssuer, KubernetesAudience          string
	KubernetesCA                                                    []byte
	PodName, PodUID                                                 string
	KubernetesTokenPath, PolicyIssuerTokenPath, RoleIssuerTokenPath string
}

// BaoDatabaseEnrollmentTokenSource supplies the controller's two projected
// issuer JWTs and obtains the scoped reader and writer JWTs from Kubernetes.
type BaoDatabaseEnrollmentTokenSource struct {
	api                           kubernetesAPI
	issuer, apiAudience           string
	apiTokenPath, policyTokenPath string
	roleTokenPath                 string
	pod                           databaseTokenBinding
}

type databaseTokenBinding struct {
	Version string `json:"apiVersion"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	UID     string `json:"uid"`
}

type databaseTokenRequestSpec struct {
	Audiences  []string             `json:"audiences"`
	Expiration int                  `json:"expirationSeconds"`
	Pod        databaseTokenBinding `json:"boundObjectRef"`
}

type databaseTokenRequest struct {
	Version string                   `json:"apiVersion"`
	Kind    string                   `json:"kind"`
	Spec    databaseTokenRequestSpec `json:"spec"`
}

func NewBaoDatabaseEnrollmentTokenSource(cfg BaoDatabaseEnrollmentTokenSourceConfig) (*BaoDatabaseEnrollmentTokenSource, error) {
	apiOrigin := cfg.KubernetesOrigin
	if apiOrigin == "" {
		apiOrigin = FoundationKubernetesHost
	}
	origin, originErr := ioriclient.NormalizeOrigin(apiOrigin)
	if cfg.KubernetesIssuer == "" {
		cfg.KubernetesIssuer = kubernetesIssuer
	}
	if cfg.KubernetesAudience == "" {
		cfg.KubernetesAudience = cfg.KubernetesIssuer
	}
	issuer, issuerErr := ioriclient.NormalizeOrigin(cfg.KubernetesIssuer)
	audience, audienceErr := ioriclient.NormalizeOrigin(cfg.KubernetesAudience)
	if originErr != nil || issuerErr != nil || issuer != cfg.KubernetesIssuer || audienceErr != nil || audience != cfg.KubernetesAudience ||
		len(cfg.PodName) > 253 || !jwsv1.ValidJTI(cfg.PodUID) {
		return nil, errors.New("invalid Kubernetes API or Pod pin for OpenBao database enrollment")
	}
	for label := range strings.SplitSeq(cfg.PodName, ".") {
		if !databaseTokenPodLabel.MatchString(label) {
			return nil, errors.New("invalid Kubernetes Pod name for OpenBao database enrollment")
		}
	}
	paths := make(map[string]bool, 3)
	for _, path := range []string{cfg.KubernetesTokenPath, cfg.PolicyIssuerTokenPath, cfg.RoleIssuerTokenPath} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || paths[path] {
			return nil, errors.New("invalid projected Kubernetes token paths for OpenBao database enrollment")
		}
		paths[path] = true
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return nil, errors.New("invalid Kubernetes API origin for OpenBao database enrollment")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cfg.KubernetesCA) {
		return nil, errors.New("invalid Kubernetes TLS CA for OpenBao database enrollment")
	}
	return &BaoDatabaseEnrollmentTokenSource{
		api:    kubernetesAPI{client: newAPIClient(roots, endpoint.Hostname()), origin: *endpoint},
		issuer: issuer, apiAudience: audience, apiTokenPath: cfg.KubernetesTokenPath,
		policyTokenPath: cfg.PolicyIssuerTokenPath, roleTokenPath: cfg.RoleIssuerTokenPath,
		pod: databaseTokenBinding{Version: "v1", Kind: "Pod", Name: cfg.PodName, UID: cfg.PodUID},
	}, nil
}

func (s *BaoDatabaseEnrollmentTokenSource) Close() {
	s.api.client.CloseIdleConnections()
}

// ForEnrollment binds the KubernetesJWT callback to the validated desired
// enrollment. Every credential use requires a fresh authoritative confirmation.
func (s *BaoDatabaseEnrollmentTokenSource) ForEnrollment(cfg DatabaseEnrollmentReconcileConfig, desired DatabaseEnrollmentDesired) (
	DatabaseEnrollmentKubernetesJWT, error,
) {
	if s == nil || s.api.client == nil || cfg.Confirm == nil {
		return nil, errors.New("OpenBao database token source requires live enrollment confirmation")
	}
	delegation, err := PlanDatabaseEnrollmentDelegation(desired, cfg.Anchors)
	if err != nil {
		return nil, err
	}
	return s.forDatabaseEnrollment(delegation.Reader, delegation.Writer, func(ctx context.Context) (DatabaseEnrollmentConfirmation, error) {
		return confirmDatabaseEnrollment(ctx, cfg, desired)
	}), nil
}

// ForKubernetesEnrollment obtains only the installed issuer JWTs and the
// two Pod-bound JWTs for this exact V2 scope and generation.
func (s *BaoDatabaseEnrollmentTokenSource) ForKubernetesEnrollment(cfg DatabaseEnrollmentReconcileConfig, scope dborderowner.Scope,
	generation string,
) (DatabaseEnrollmentKubernetesJWT, error) {
	if s == nil || s.api.client == nil || cfg.Confirm == nil {
		return nil, errors.New("OpenBao database token source requires live enrollment confirmation")
	}
	plan, err := planDatabaseKubernetesEnrollment(scope, generation)
	if err != nil {
		return nil, err
	}
	return s.forDatabaseEnrollment(plan.roles[0], plan.roles[1], func(ctx context.Context) (DatabaseEnrollmentConfirmation, error) {
		return confirmDatabaseKubernetesEnrollment(ctx, cfg.Confirm, scope, generation)
	}), nil
}

func (s *BaoDatabaseEnrollmentTokenSource) forDatabaseEnrollment(reader, writer DatabaseEnrollmentKubernetesRole,
	confirm func(context.Context) (DatabaseEnrollmentConfirmation, error),
) DatabaseEnrollmentKubernetesJWT {
	type authorization struct{ audience, projectedPath string }
	allowed := map[string]authorization{
		DatabaseEnrollmentPolicyIssuerRole: {(FoundationRole{Name: DatabaseEnrollmentPolicyIssuerRole}).Audience(), s.policyTokenPath},
		DatabaseEnrollmentRoleIssuerRole:   {(FoundationRole{Name: DatabaseEnrollmentRoleIssuerRole}).Audience(), s.roleTokenPath},
		reader.Name:                        {audience: reader.Audience},
		writer.Name:                        {audience: writer.Audience},
	}
	return func(ctx context.Context, role, audience string, before DatabaseEnrollmentConfirmation) (string, time.Time, error) {
		entry, ok := allowed[role]
		if !ok || audience != entry.audience || ctx == nil {
			return "", time.Time{}, errDatabaseKubernetesAudience
		}
		fact, err := confirm(ctx)
		if err != nil {
			return "", time.Time{}, err
		}
		if !fact.sameAssignment(before) {
			return "", time.Time{}, errDatabaseKubernetesToken
		}
		return s.enrollmentCredential(ctx, entry.projectedPath, audience, fact.ValidUntil)
	}
}

func (s *BaoDatabaseEnrollmentTokenSource) enrollmentCredential(ctx context.Context, path, audience string, until time.Time) (string, time.Time, error) {
	if err := checkDatabaseEnrollmentDeadline(ctx, until); err != nil {
		return "", time.Time{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	var token string
	var expiry time.Time
	var err error
	if path != "" {
		var claims databaseTokenClaims
		token, claims, err = s.readToken(ctx, path, audience)
		expiry = time.Unix(claims.expiresAt, 0)
	} else {
		token, expiry, err = s.issue(ctx, audience)
	}
	if err != nil {
		return "", time.Time{}, err
	}
	until = earlierDatabaseEnrollmentDeadline(until, expiry)
	if err := checkDatabaseEnrollmentDeadline(ctx, until); err != nil {
		return "", time.Time{}, err
	}
	return token, until, nil
}

func (s *BaoDatabaseEnrollmentTokenSource) readToken(ctx context.Context, path, audience string) (string, databaseTokenClaims, error) {
	return readPlatformPodToken(ctx, path, audience, s.issuer, s.pod.Name, s.pod.UID)
}

func readPlatformPodToken(ctx context.Context, path, audience, issuer, podName, podUID string) (string, databaseTokenClaims, error) {
	if err := ctx.Err(); err != nil {
		return "", databaseTokenClaims{}, err
	}
	raw, err := readProjected(path)
	defer clear(raw)
	if err != nil {
		return "", databaseTokenClaims{}, errDatabaseKubernetesToken
	}
	token := strings.TrimSpace(string(raw))
	claims, err := checkPlatformPodToken(token, audience, issuer, podName, podUID, time.Now())
	if err != nil || ctx.Err() != nil {
		return "", databaseTokenClaims{}, errDatabaseKubernetesToken
	}
	return token, claims, nil
}

func (s *BaoDatabaseEnrollmentTokenSource) issue(ctx context.Context, audience string) (string, time.Time, error) {
	bearer, identity, err := s.readToken(ctx, s.apiTokenPath, s.apiAudience)
	if err != nil {
		return "", time.Time{}, err
	}
	until := time.Unix(identity.expiresAt, 0)
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	payload, err := json.Marshal(databaseTokenRequest{Version: databaseTokenRequestVersion, Kind: "TokenRequest",
		Spec: databaseTokenRequestSpec{Audiences: []string{audience}, Expiration: databaseKubernetesTokenLifetime, Pod: s.pod}})
	if err != nil {
		return "", time.Time{}, errors.New("could not encode Kubernetes database enrollment TokenRequest")
	}
	controller := FoundationAuditor()
	path := "/api/v1/namespaces/" + controller.Namespace + "/serviceaccounts/" + controller.ServiceAccount + "/token"
	api := s.api
	api.token = bearer
	if err := checkDatabaseEnrollmentDeadline(ctx, until); err != nil {
		return "", time.Time{}, err
	}
	var raw json.RawMessage
	err = api.request(ctx, http.MethodPost, path, payload, &raw)
	defer clear(raw)
	if err != nil {
		return "", time.Time{}, err
	}
	token, expires, err := s.tokenResponse(raw, audience, identity.accountUID, time.Now())
	if err != nil {
		return "", time.Time{}, err
	}
	if err := checkDatabaseEnrollmentDeadline(ctx, expires); err != nil {
		return "", time.Time{}, err
	}
	return token, expires, nil
}

func (s *BaoDatabaseEnrollmentTokenSource) tokenResponse(raw []byte, audience, accountUID string, now time.Time) (string, time.Time, error) {
	response, err := nativecreate.DecodeObject(raw)
	spec, _ := response["spec"].(map[string]any)
	bound, _ := spec["boundObjectRef"].(map[string]any)
	status, _ := response["status"].(map[string]any)
	stamp, _ := status["expirationTimestamp"].(string)
	expires, stampErr := time.Parse(time.RFC3339, stamp)
	if err != nil || response["apiVersion"] != databaseTokenRequestVersion || response["kind"] != "TokenRequest" ||
		!databaseTokenAudience(spec["audiences"], audience) || databaseTokenInteger(spec["expirationSeconds"]) != databaseKubernetesTokenLifetime ||
		bound["apiVersion"] != s.pod.Version || bound["kind"] != s.pod.Kind || bound["name"] != s.pod.Name || bound["uid"] != s.pod.UID ||
		stampErr != nil || !now.Before(expires) || expires.After(now.Add(databaseKubernetesTokenLifetime*time.Second+databaseKubernetesClockSkew)) {
		return "", time.Time{}, errDatabaseKubernetesToken
	}
	token, _ := status["token"].(string)
	claims, err := s.checkToken(token, audience, now)
	if err != nil || claims.accountUID != accountUID || !claims.hasCredentialID || claims.issuedAt < now.Add(-databaseKubernetesClockSkew).Unix() ||
		claims.expiresAt-claims.issuedAt != databaseKubernetesTokenLifetime || claims.expiresAt < expires.Unix() ||
		claims.expiresAt > expires.Add(databaseKubernetesClockSkew).Unix() {
		return "", time.Time{}, errDatabaseKubernetesToken
	}
	return token, earlierDatabaseEnrollmentDeadline(expires, time.Unix(claims.expiresAt, 0)), nil
}

type databaseTokenClaims struct {
	issuedAt, expiresAt int64
	accountUID          string
	hasCredentialID     bool
}

// checkToken checks the credential shape and pins before forwarding it. The
// target Kubernetes API or OpenBao TokenReview authenticates the signature.
func (s *BaoDatabaseEnrollmentTokenSource) checkToken(token, audience string, now time.Time) (databaseTokenClaims, error) {
	return checkPlatformPodToken(token, audience, s.issuer, s.pod.Name, s.pod.UID, now)
}

func checkPlatformPodToken(token, audience, issuer, podName, podUID string, now time.Time) (databaseTokenClaims, error) {
	var none databaseTokenClaims
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	controller := FoundationAuditor()
	if err != nil || actor.Namespace != controller.Namespace || actor.ServiceAccount != controller.ServiceAccount ||
		actor.PodName != podName || actor.PodUID != podUID || !jwsv1.ValidJTI(actor.UID) {
		return none, errDatabaseKubernetesToken
	}
	_, encoded, _ := strings.Cut(token, ".")
	encoded, _, _ = strings.Cut(encoded, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	defer clear(raw)
	if err != nil {
		return none, errDatabaseKubernetesToken
	}
	claims, err := nativecreate.DecodeObject(raw)
	iat := databaseTokenInteger(claims["iat"])
	nbf := databaseTokenInteger(claims["nbf"])
	exp := databaseTokenInteger(claims["exp"])
	latest := now.Add(databaseKubernetesClockSkew).Unix()
	if err != nil || claims["iss"] != issuer || !databaseTokenAudience(claims["aud"], audience) || iat <= 0 || iat > latest ||
		nbf < iat || nbf > latest || exp <= now.Unix() || exp <= nbf {
		return none, errDatabaseKubernetesToken
	}
	return databaseTokenClaims{issuedAt: iat, expiresAt: exp, accountUID: actor.UID, hasCredentialID: actor.CredentialID != ""}, nil
}

func databaseTokenAudience(claim any, audience string) bool {
	values, _ := claim.([]any)
	return len(values) == 1 && values[0] == audience
}

func databaseTokenInteger(claim any) int64 {
	value, _ := claim.(json.Number)
	integer, err := value.Int64()
	if err != nil {
		return 0
	}
	return integer
}
