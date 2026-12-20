// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

// OpenBaoDatabaseEnrollmentReadCredential is issued by the separate
// installation reader authority. One batch token covers the exact GET paths
// for one generation and expires within OpenBao's enrollment limit.
type OpenBaoDatabaseEnrollmentReadCredential struct {
	Scope      dborderowner.Scope
	Generation string
	Namespace  string
	Token      string
	ExpiresAt  time.Time
}

type OpenBaoDatabaseEnrollmentReaderConfig struct {
	Origin            string
	RootCAs           *x509.CertPool
	ClientCertificate tls.Certificate
	ServerSPKISHA256  [sha256.Size]byte
	ReadCredential    func(context.Context, dborderowner.Scope, string) (OpenBaoDatabaseEnrollmentReadCredential, error)
}

type OpenBaoDatabaseEnrollmentNativeRole struct {
	Name        string
	Certificate map[string]any
	Policy      map[string]any
	Entity      map[string]any
}

// OpenBaoDatabaseEnrollmentNativeReadback carries control-plane records for
// validating a public enrollment receipt. It contains no token or KV values.
type OpenBaoDatabaseEnrollmentNativeReadback struct {
	Namespace, ClosingNamespace  map[string]any
	PrimaryMount, BindingMount   map[string]any
	PrimaryConfig, BindingConfig map[string]any
	AuthMount                    map[string]any
	IssuerPEM, ClosingIssuerPEM  string
	Roles                        [6]OpenBaoDatabaseEnrollmentNativeRole
	ServerSPKISHA256             [sha256.Size]byte
	ObservedAt, ValidUntil       time.Time
}

type OpenBaoDatabaseEnrollmentReader struct {
	native       OpenBaoBindingEnrollmentReader
	server       [sha256.Size]byte
	clientExpiry time.Time
	credential   func(context.Context, dborderowner.Scope, string) (OpenBaoDatabaseEnrollmentReadCredential, error)
}

const (
	openBaoEnrollmentPrimaryMount = databaseidentity.OpenBaoPrimaryMount
	openBaoEnrollmentBindingMount = databaseidentity.OpenBaoBindingMount
	openBaoEnrollmentIssuerPath   = "pki-d5-binding-client/cert/ca"
)

func NewOpenBaoDatabaseEnrollmentReader(cfg OpenBaoDatabaseEnrollmentReaderConfig) (*OpenBaoDatabaseEnrollmentReader, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Origin)
	if err != nil || origin != cfg.Origin || cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) ||
		cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) || cfg.ReadCredential == nil ||
		len(cfg.ClientCertificate.Certificate) == 0 || cfg.ClientCertificate.PrivateKey == nil {
		return nil, dborderowner.ErrInvalid
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	certificate := cfg.ClientCertificate
	certificate.Certificate = slices.Clone(certificate.Certificate)
	for i := range certificate.Certificate {
		certificate.Certificate[i] = slices.Clone(certificate.Certificate[i])
	}
	certificate.SupportedSignatureAlgorithms = slices.Clone(certificate.SupportedSignatureAlgorithms)
	certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
	now := time.Now()
	if err != nil || certificate.Leaf.IsCA || !slices.Contains(certificate.Leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		now.Before(certificate.Leaf.NotBefore) || !now.Before(certificate.Leaf.NotAfter) ||
		sha256.Sum256(certificate.Leaf.RawSubjectPublicKeyInfo) == cfg.ServerSPKISHA256 {
		return nil, dborderowner.ErrInvalid
	}
	client := openBaoBindingClient(OpenBaoBrokerConfig{RootCAs: cfg.RootCAs.Clone(), Timeout: dborderowner.DatabaseProviderProbeLifetime})
	transport := client.Transport.(*http.Transport)
	tlsBase := transport.TLSClientConfig
	tlsBase.ServerName = endpoint.Hostname()
	tlsBase.VerifyConnection = func(state tls.ConnectionState) error {
		if _, ok := enrollmentDatabaseServerPeer(&state, cfg.ServerSPKISHA256, time.Now()); !ok {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
		defer cancel()
		return dialOpenBaoDatabaseEnrollment(ctx, network, address, transport.DialContext, tlsBase, &certificate)
	}
	return &OpenBaoDatabaseEnrollmentReader{native: OpenBaoBindingEnrollmentReader{origin: *endpoint, client: client},
		server: cfg.ServerSPKISHA256, clientExpiry: certificate.Leaf.NotAfter, credential: cfg.ReadCredential}, nil
}

func dialOpenBaoDatabaseEnrollment(ctx context.Context, network, address string, dial func(context.Context, string, string) (net.Conn, error),
	base *tls.Config, certificate *tls.Certificate,
) (net.Conn, error) {
	connection, err := dial(ctx, network, address)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	config := base.Clone()
	requested := false
	config.GetClientCertificate = func(hello *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if err := hello.SupportsCertificate(certificate); err != nil {
			return nil, dborderowner.ErrUnavailable
		}
		requested = true
		return certificate, nil
	}
	tlsConnection := tls.Client(connection, config)
	if err := tlsConnection.HandshakeContext(ctx); err != nil || !requested || ctx.Err() != nil {
		connection.Close()
		return nil, dborderowner.ErrUnavailable
	}
	return tlsConnection, nil
}

// Read opens no provider writer and never logs in as the provisioner. It
// reads only the enrolled role, policy, mount and entity records on the
// active peer, closing on the same namespace incarnation and issuing CA.
func (r *OpenBaoDatabaseEnrollmentReader) Read(ctx context.Context, scope dborderowner.Scope, generation string) (OpenBaoDatabaseEnrollmentNativeReadback, error) {
	var none OpenBaoDatabaseEnrollmentNativeReadback
	if r == nil || ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	names, err := DatabaseEnrollmentNames(scope, generation)
	if err != nil {
		return none, err
	}
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	until, err := r.active(ctx)
	if err != nil {
		return none, err
	}
	deadline, _ := ctx.Deadline()
	until = earlierOpenBaoTime(earlierOpenBaoTime(until, deadline), r.clientExpiry)
	credentials, err := r.readCredential(ctx, scope, generation, until)
	if err != nil {
		return none, err
	}
	ctx, stop := context.WithDeadline(ctx, credentials.ExpiresAt)
	defer stop()
	return r.readScope(ctx, names, generation, credentials)
}

func (r *OpenBaoDatabaseEnrollmentReader) readCredential(ctx context.Context, scope dborderowner.Scope, generation string, until time.Time) (OpenBaoDatabaseEnrollmentReadCredential, error) {
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if ctx.Err() != nil {
		return OpenBaoDatabaseEnrollmentReadCredential{}, dborderowner.ErrUnavailable
	}
	credential, err := r.credential(ctx, scope, generation)
	received := time.Now()
	if err != nil || ctx.Err() != nil || credential.Scope != scope || credential.Generation != generation ||
		credential.Namespace != DatabaseEnrollmentParentNamespace || len(credential.Token) > maxOpenBaoBindingToken ||
		!openBaoBindingToken.MatchString(credential.Token) || (!strings.HasPrefix(credential.Token, "hvb.") && !strings.HasPrefix(credential.Token, "b.")) ||
		!received.Before(credential.ExpiresAt) || credential.ExpiresAt.After(received.Add(maxOpenBaoBindingTTL)) {
		return OpenBaoDatabaseEnrollmentReadCredential{}, dborderowner.ErrUnavailable
	}
	credential.ExpiresAt = earlierOpenBaoTime(until, credential.ExpiresAt)
	return credential, nil
}

func (r *OpenBaoDatabaseEnrollmentReader) readScope(ctx context.Context, names OpenBaoDatabaseEnrollmentNames, generation string,
	credential OpenBaoDatabaseEnrollmentReadCredential,
) (OpenBaoDatabaseEnrollmentNativeReadback, error) {
	var none OpenBaoDatabaseEnrollmentNativeReadback
	read := func(path, mountType string) map[string]any {
		return r.native.readNativeMountType(ctx, OpenBaoBindingNativeRequestCredential{Path: path, Namespace: credential.Namespace,
			Token: credential.Token, ExpiresAt: credential.ExpiresAt}, mountType)
	}
	issuer := func() string {
		data := r.native.readNativeMountType(ctx, OpenBaoBindingNativeRequestCredential{Path: openBaoEnrollmentIssuerPath,
			ExpiresAt: credential.ExpiresAt}, "pki")
		if data["private_key"] != nil {
			return ""
		}
		pem, _ := data["certificate"].(string)
		return pem
	}
	namespacePath := openBaoDatabaseNamespacePath(names.Namespace)
	namespace := read(namespacePath, "")
	currentGeneration, namespaceID := openBaoDatabaseNamespacePins(namespace, names.Namespace)
	if currentGeneration != generation || namespaceID == "" {
		return none, dborderowner.ErrUnavailable
	}
	incarnation := OpenBaoDatabaseEnrollmentNativeReadback{Namespace: namespace, IssuerPEM: issuer()}
	if incarnation.IssuerPEM == "" {
		return none, dborderowner.ErrUnavailable
	}
	child := strings.TrimPrefix(names.Namespace, DatabaseEnrollmentParentNamespace+"/") + "/"
	mounts, auth := read(child+"sys/mounts", ""), read(child+"sys/auth", "")
	incarnation.PrimaryMount, _ = mounts[openBaoEnrollmentPrimaryMount+"/"].(map[string]any)
	incarnation.BindingMount, _ = mounts[openBaoEnrollmentBindingMount+"/"].(map[string]any)
	incarnation.AuthMount, _ = auth[databaseEnrollmentCertMount+"/"].(map[string]any)
	incarnation.PrimaryConfig = read(child+openBaoEnrollmentPrimaryMount+"/config", "kv")
	incarnation.BindingConfig = read(child+openBaoEnrollmentBindingMount+"/config", "kv")
	if incarnation.PrimaryMount == nil || incarnation.BindingMount == nil || incarnation.AuthMount == nil ||
		incarnation.PrimaryConfig == nil || incarnation.BindingConfig == nil {
		return none, dborderowner.ErrUnavailable
	}
	for i, name := range names.RoleNames() {
		role := OpenBaoDatabaseEnrollmentNativeRole{Name: name,
			Certificate: read(child+"auth/"+databaseEnrollmentCertMount+"/certs/"+name, "cert"),
			Policy:      read(child+"sys/policies/acl/"+name, ""), Entity: read(child+"identity/entity/name/"+name, "identity")}
		if role.Certificate == nil || role.Policy == nil || role.Entity == nil {
			return none, dborderowner.ErrUnavailable
		}
		incarnation.Roles[i] = role
	}
	incarnation.ClosingIssuerPEM = issuer()
	incarnation.ClosingNamespace = read(namespacePath, "")
	closingGeneration, closingID := openBaoDatabaseNamespacePins(incarnation.ClosingNamespace, names.Namespace)
	if closingGeneration != generation || closingID != namespaceID || incarnation.ClosingIssuerPEM == "" {
		return none, dborderowner.ErrUnavailable
	}
	expiry, err := r.active(ctx)
	if err != nil {
		return none, err
	}
	incarnation.ObservedAt, incarnation.ValidUntil = time.Now().UTC(), earlierOpenBaoTime(expiry, credential.ExpiresAt).UTC()
	if ctx.Err() != nil || !incarnation.ObservedAt.Before(incarnation.ValidUntil) {
		return none, dborderowner.ErrUnavailable
	}
	incarnation.ServerSPKISHA256 = r.server
	return incarnation, nil
}

func (r *OpenBaoDatabaseEnrollmentReader) active(ctx context.Context) (time.Time, error) {
	endpoint := r.native.origin
	endpoint.Path = "/v1/sys/health"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := r.native.client.Do(request)
	if err != nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	leaf, ok := enrollmentDatabaseServerPeer(response.TLS, r.server, time.Now())
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if !ok || response.StatusCode != http.StatusOK || err != nil || media != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoBindingResponse {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoBindingResponse+1))
	if err != nil || len(raw) > maxOpenBaoBindingResponse || ctx.Err() != nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	health := jsonObject(raw)
	if health["initialized"] != true || health["sealed"] != false || health["standby"] != false ||
		(health["performance_standby"] != nil && health["performance_standby"] != false) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return leaf.NotAfter, nil
}

func enrollmentDatabaseServerPeer(state *tls.ConnectionState, expected [sha256.Size]byte, now time.Time) (*x509.Certificate, bool) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return nil, false
	}
	leaf := state.PeerCertificates[0]
	return leaf, leaf != nil && !leaf.IsCA && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter) &&
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == expected
}
