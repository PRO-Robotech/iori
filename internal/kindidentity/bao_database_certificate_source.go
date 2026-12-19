// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

// BaoDatabaseDataCertificateSourceConfig pins the API and the local iori-proxy
// Pod. KubernetesTokenFile is the explicitly projected 600s API-audience
// ServiceAccount token. The kubelet obtains it through TokenRequest. The
// Kubernetes CA file and the two OpenBao Anchors contain only public CAs.
type BaoDatabaseDataCertificateSourceConfig struct {
	KubernetesOrigin, KubernetesIssuer, KubernetesAudience string
	KubernetesCAFile, KubernetesTokenFile                  string
	PodName, PodUID                                        string
	Anchors                                                map[string]string
}

// BaoDatabaseDataCertificateSource reads only the already enrolled TLS Secret.
// Configure its ServiceAccount with named Secret GET grants for the active
// enrollments and restrict these Secret writers to cert-manager in admission.
type BaoDatabaseDataCertificateSource struct {
	api                              kubernetesAPI
	tokenFile, tokenIssuer, audience string
	podName, podUID                  string
	root, issuer                     *x509.Certificate
}

func NewBaoDatabaseDataCertificateSource(cfg BaoDatabaseDataCertificateSourceConfig) (*BaoDatabaseDataCertificateSource, error) {
	if cfg.KubernetesOrigin == "" {
		cfg.KubernetesOrigin = FoundationKubernetesHost
	}
	if cfg.KubernetesIssuer == "" {
		cfg.KubernetesIssuer = kubernetesIssuer
	}
	if cfg.KubernetesAudience == "" {
		cfg.KubernetesAudience = cfg.KubernetesIssuer
	}
	origin, originErr := ioriclient.NormalizeOrigin(cfg.KubernetesOrigin)
	issuer, issuerErr := ioriclient.NormalizeOrigin(cfg.KubernetesIssuer)
	audience, audienceErr := ioriclient.NormalizeOrigin(cfg.KubernetesAudience)
	if originErr != nil || issuerErr != nil || issuer != cfg.KubernetesIssuer || audienceErr != nil || audience != cfg.KubernetesAudience ||
		len(cfg.PodName) > 253 || !jwsv1.ValidJTI(cfg.PodUID) {
		return nil, errors.New("invalid Kubernetes API or Pod pins for the database TLS Secret")
	}
	for label := range strings.SplitSeq(cfg.PodName, ".") {
		if !databaseTokenPodLabel.MatchString(label) {
			return nil, errors.New("invalid Kubernetes Pod name for the database TLS Secret")
		}
	}
	if !filepath.IsAbs(cfg.KubernetesCAFile) || filepath.Clean(cfg.KubernetesCAFile) != cfg.KubernetesCAFile ||
		!filepath.IsAbs(cfg.KubernetesTokenFile) || filepath.Clean(cfg.KubernetesTokenFile) != cfg.KubernetesTokenFile ||
		cfg.KubernetesCAFile == cfg.KubernetesTokenFile {
		return nil, errors.New("invalid projected Kubernetes files for the database TLS Secret")
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return nil, errors.New("invalid Kubernetes API origin for the database TLS Secret")
	}
	ca, err := readProjected(cfg.KubernetesCAFile)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid projected Kubernetes API CA for the database TLS Secret")
	}
	rootCA, issuingCA := databaseDataCertificateAuthorities(cfg.Anchors)
	if rootCA == nil {
		return nil, errors.New("invalid D5 trust anchors for the database TLS Secret")
	}
	return &BaoDatabaseDataCertificateSource{
		api:       kubernetesAPI{client: newAPIClient(roots, endpoint.Hostname()), origin: *endpoint},
		tokenFile: cfg.KubernetesTokenFile, tokenIssuer: issuer, audience: audience, podName: cfg.PodName, podUID: cfg.PodUID,
		root: rootCA, issuer: issuingCA,
	}, nil
}

func (s *BaoDatabaseDataCertificateSource) Close() {
	if s != nil && s.api.client != nil {
		s.api.client.CloseIdleConnections()
	}
}

type baoDatabaseDataTLSSecret struct {
	APIVersion string                             `json:"apiVersion"`
	Kind       string                             `json:"kind"`
	Type       string                             `json:"type"`
	Metadata   BaoDatabaseDataCertificateMetadata `json:"metadata"`
	Data       map[string][]byte                  `json:"data"`
}

// LoadCertificate reads the key only after the caller has confirmed this
// enrollment under its active access fence. Each invocation reads the current
// projected token and makes one exact-name GET. The leaf must equal the
// enrollment's DER pin even if cert-manager has renewed it with the same key.
func (s *BaoDatabaseDataCertificateSource) LoadCertificate(ctx context.Context, entry dborderowner.OpenBaoDatabaseDataIssuerEnrollment) (tls.Certificate, error) {
	var none tls.Certificate
	profile, err := newDatabaseDataCertificateProfile(entry.SourceID, entry.Enrollment)
	if s == nil || s.api.client == nil || ctx == nil || ctx.Err() != nil || err != nil ||
		entry.CertificateSHA256 == ([sha256.Size]byte{}) ||
		entry.TokenTTL < time.Second || entry.TokenTTL > dborderowner.OpenBaoDatabaseDataMaxTokenTTL || entry.TokenTTL%time.Second != 0 ||
		(!entry.PolicyExpiresAt.IsZero() && !time.Now().Add(entry.TokenTTL).Before(entry.PolicyExpiresAt)) {
		return none, errDatabaseDataCertificate
	}
	token, expiry, err := s.readToken()
	if err != nil {
		return none, err
	}
	fetch, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	api := s.api
	api.token = token
	var raw json.RawMessage
	defer func() { clear(raw) }()
	path := "/api/v1/namespaces/" + databaseDataCertificateNamespace + "/secrets/" + profile.name
	if err := api.get(fetch, path, &raw); err != nil {
		return none, err
	}
	// Reject duplicate properties. Both buffers can contain the encoded key.
	checked, err := jcs.Transform(raw)
	defer clear(checked)
	var secret baoDatabaseDataTLSSecret
	defer func() {
		for _, material := range secret.Data {
			clear(material)
		}
	}()
	if err != nil || json.Unmarshal(raw, &secret) != nil || !secret.matches(profile) {
		return none, errDatabaseDataCertificate
	}
	now := time.Now()
	leaf := verifiedDatabaseDataCertificateLeaf(secret.Data["tls.crt"], profile.role, s.root, s.issuer, now)
	if leaf == nil || sha256.Sum256(leaf.Raw) != entry.CertificateSHA256 || !now.Add(entry.TokenTTL).Before(leaf.NotAfter) ||
		(!entry.PolicyExpiresAt.IsZero() && !now.Add(entry.TokenTTL).Before(entry.PolicyExpiresAt)) ||
		!pinnedDatabaseDataCertificateCAs(secret.Data["ca.crt"], s.root, s.issuer) {
		return none, errDatabaseDataCertificate
	}
	key := parseDatabaseDataCertificateKey(secret.Data["tls.key"])
	if key == nil || !key.PublicKey.Equal(leaf.PublicKey) || fetch.Err() != nil {
		return none, errDatabaseDataCertificate
	}
	return tls.Certificate{Certificate: [][]byte{leaf.Raw, s.issuer.Raw}, PrivateKey: key, Leaf: leaf}, nil
}

func (s *BaoDatabaseDataCertificateSource) readToken() (string, time.Time, error) {
	raw, err := readProjected(s.tokenFile)
	defer clear(raw)
	if err != nil {
		return "", time.Time{}, errDatabaseKubernetesToken
	}
	token := string(bytes.TrimSpace(raw))
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	proxy := FoundationProxyReader().Role
	if err != nil || actor.Namespace != proxy.Namespace || actor.ServiceAccount != proxy.ServiceAccount ||
		actor.PodName != s.podName || actor.PodUID != s.podUID || !jwsv1.ValidJTI(actor.UID) {
		return "", time.Time{}, errDatabaseKubernetesToken
	}
	_, encoded, _ := strings.Cut(token, ".")
	encoded, _, _ = strings.Cut(encoded, ".")
	payload, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	defer clear(payload)
	if err != nil {
		return "", time.Time{}, errDatabaseKubernetesToken
	}
	claims, err := nativecreate.DecodeObject(payload)
	iat, nbf, exp := databaseTokenInteger(claims["iat"]), databaseTokenInteger(claims["nbf"]), databaseTokenInteger(claims["exp"])
	now := time.Now()
	latest := now.Add(databaseKubernetesClockSkew).Unix()
	if err != nil || claims["iss"] != s.tokenIssuer || !databaseTokenAudience(claims["aud"], s.audience) ||
		iat <= 0 || iat > latest || nbf < iat || nbf > latest || exp <= now.Unix() || exp <= nbf ||
		exp-iat > databaseKubernetesTokenLifetime {
		return "", time.Time{}, errDatabaseKubernetesToken
	}
	return token, time.Unix(exp, 0), nil
}

func (s baoDatabaseDataTLSSecret) matches(profile databaseDataCertificateProfile) bool {
	m := s.Metadata
	a := m.Annotations
	if s.APIVersion != "v1" || s.Kind != "Secret" || s.Type != "kubernetes.io/tls" ||
		m.Name != profile.name || m.Namespace != databaseDataCertificateNamespace || !jwsv1.ValidJTI(m.UID) ||
		m.ResourceVersion == "" || m.DeletionTimestamp != nil || len(m.OwnerReferences) > 1 ||
		a["cert-manager.io/certificate-name"] != profile.name || a["cert-manager.io/common-name"] != profile.role ||
		a["cert-manager.io/issuer-name"] != profile.issuer || a["cert-manager.io/issuer-kind"] != "Issuer" ||
		a["cert-manager.io/issuer-group"] != databaseDataCertificateGroup || a[databaseDataCertEnrollmentPin] != profile.enrollmentPin {
		return false
	}
	if len(m.OwnerReferences) == 1 {
		owner := m.OwnerReferences[0]
		if owner.APIVersion != databaseDataCertificateVersion || owner.Kind != "Certificate" || owner.Name != profile.name || !jwsv1.ValidJTI(owner.UID) {
			return false
		}
	}
	return len(s.Data) == 3 && len(s.Data["tls.crt"]) != 0 && len(s.Data["tls.key"]) != 0 && len(s.Data["ca.crt"]) != 0
}

func databaseDataCertificateAuthorities(anchors map[string]string) (root, issuer *x509.Certificate) {
	issuer = databaseEnrollmentIssuer(anchors)
	root, err := kindRoot(anchors["root.crt"], time.Now())
	if err != nil || issuer == nil {
		return nil, nil
	}
	return root, issuer
}

func verifiedDatabaseDataCertificateLeaf(chain []byte, role string, root, issuer *x509.Certificate, now time.Time) *x509.Certificate {
	leaf := verifiedKindLeaf(chain, kindPKIRole{authority: kindD5BindingClientCA, commonName: role}, issuer, root, now)
	if leaf == nil || !bytes.Equal(leaf.AuthorityKeyId, issuer.SubjectKeyId) {
		return nil
	}
	return leaf
}

func pinnedDatabaseDataCertificateCAs(chain []byte, root, issuer *x509.Certificate) bool {
	first, rest := decodeDatabaseDataCertificatePEM(chain, "CERTIFICATE")
	if first == nil {
		return false
	}
	if len(rest) == 0 {
		return bytes.Equal(first, root.Raw) || bytes.Equal(first, issuer.Raw)
	}
	last, tail := decodeDatabaseDataCertificatePEM(rest, "CERTIFICATE")
	return len(tail) == 0 && bytes.Equal(first, issuer.Raw) && bytes.Equal(last, root.Raw)
}

func parseDatabaseDataCertificateKey(keyPEM []byte) *ecdsa.PrivateKey {
	der, rest := decodeDatabaseDataCertificatePEM(keyPEM, "PRIVATE KEY")
	defer clear(der)
	if der == nil || len(rest) != 0 {
		return nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	ecdsaKey, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || !kindPKIP256(&ecdsaKey.PublicKey) {
		return nil
	}
	return ecdsaKey
}

func decodeDatabaseDataCertificatePEM(data []byte, kind string) ([]byte, []byte) {
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN "+kind+"-----\n")) {
		return nil, nil
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(block.Headers) != 0 ||
		bytes.Count(data[:len(data)-len(rest)], []byte("-----BEGIN")) != 1 {
		return nil, nil
	}
	return block.Bytes, bytes.TrimSpace(rest)
}
