// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package kindidentity publishes the public verifier for the first Kaname
// controller credential from the current Kubernetes API.
package kindidentity

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	Namespace     = "prt-kaname"
	ConfigMapName = "iori-kind-identity"
	ConfigMapPath = "/api/v1/namespaces/" + Namespace + "/configmaps/" + ConfigMapName

	discoveryPath     = "/.well-known/openid-configuration"
	jwksPath          = "/openid/v1/jwks"
	controllerSubject = "system:serviceaccount:prt-iori:iori-controller"
	maxTrust          = 48 * time.Hour
	initialTrust      = 46 * time.Hour
	intentFile        = "initial-federation.json"
	intentDigest      = "initial-federation.sha256"
	signerKey         = "signer.kid"
)

var (
	resourceName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	accountID    = regexp.MustCompile(`^acc[0-9a-hjkmnp-tv-z]{17}$`)
	clientID     = regexp.MustCompile(`^soc[0-9a-hjkmnp-tv-z]{17}$`)
	idEncoding   = base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding)
)

// Config contains the live server pins rendered by the prerequisite chart and
// the Kaname account and manifest selection for this installation.
type Config struct {
	Version         int       `json:"version"`
	APIServiceIP    string    `json:"apiServiceIp"`
	APIEndpointIP   string    `json:"apiEndpointIp"`
	APIEndpointPort uint16    `json:"apiEndpointPort"`
	Federation      Selection `json:"federation"`
}

// Selection is the intended Kaname installation's identity and audience.
type Selection struct {
	Module             string `json:"module"`
	AccountID          string `json:"accountId"`
	ServiceAccountName string `json:"serviceAccountName"`
	Audience           string `json:"audience"`
}

func (c Config) validate() error {
	service, svcErr := netip.ParseAddr(c.APIServiceIP)
	endpoint, endpointErr := netip.ParseAddr(c.APIEndpointIP)
	if c.Version != 1 || svcErr != nil || endpointErr != nil || !usableAPIAddress(service) || !usableAPIAddress(endpoint) ||
		service.String() != c.APIServiceIP || endpoint.String() != c.APIEndpointIP || service == endpoint || c.APIEndpointPort == 0 {
		return errors.New("invalid Kind Kubernetes API Service and single backend pins")
	}
	if !resourceName.MatchString(c.Federation.Module) || !accountID.MatchString(c.Federation.AccountID) ||
		!resourceName.MatchString(c.Federation.ServiceAccountName) || !validHTTPS(c.Federation.Audience) {
		return errors.New("invalid Kind federation manifest, account, service account or audience")
	}
	return nil
}

func usableAPIAddress(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && !ip.IsLoopback() && !ip.IsUnspecified() &&
		!ip.IsMulticast() && !ip.Is4In6()
}

func validHTTPS(raw string) bool {
	if len(raw) < len("https://a") || len(raw) > 512 || strings.ContainsAny(raw, "\\?#") ||
		strings.ContainsFunc(raw, func(r rune) bool { return r < '!' || r > '~' }) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") ||
		u.RawPath != "" || u.String() != raw {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		return err == nil && port != 0
	}
	return true
}

func (c Config) advertisedJWKS() string {
	return "https://" + net.JoinHostPort(c.APIEndpointIP, strconv.Itoa(int(c.APIEndpointPort))) + jwksPath
}

type federationIntent struct {
	Module             string `json:"module"`
	AccountID          string `json:"accountId"`
	ServiceAccountName string `json:"serviceAccountName"`
	ClientID           string `json:"clientId"`
	Issuer             string `json:"issuer"`
	Subject            string `json:"subject"`
	Audience           string `json:"audience"`
	KeyAlgorithm       string `json:"keyAlgorithm"`
	PublicKeyPEM       string `json:"publicKeyPem"`
	ExpiresAt          int64  `json:"expiresAt"`
}

type publicIdentity struct {
	issuer, kid, pem string
}

func (p publicIdentity) intent(selection Selection, id string, expiry int64) federationIntent {
	return federationIntent{Module: selection.Module, AccountID: selection.AccountID, ServiceAccountName: selection.ServiceAccountName,
		ClientID: id, Issuer: p.issuer, Subject: controllerSubject, Audience: selection.Audience, KeyAlgorithm: "RS256",
		PublicKeyPEM: p.pem, ExpiresAt: expiry}
}

func (p publicIdentity) initialData(selection Selection, now time.Time) (map[string]string, error) {
	var entropy [11]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return nil, errors.New("could not generate a Kaname client ID")
	}
	id := "soc" + idEncoding.EncodeToString(entropy[:])[:17]
	intent := p.intent(selection, id, now.Add(initialTrust).Unix())
	raw, err := encodeIntent(intent)
	if err != nil {
		return nil, err
	}
	return map[string]string{intentFile: string(raw), intentDigest: digest(raw), signerKey: p.kid}, nil
}

func encodeIntent(intent federationIntent) ([]byte, error) {
	raw, err := json.MarshalIndent(intent, "", "  ")
	if err != nil {
		return nil, errors.New("could not encode the initial federation intent")
	}
	return append(raw, '\n'), nil
}

func digest(raw []byte) string {
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func (p publicIdentity) matches(data map[string]string, selection Selection, now time.Time) bool {
	raw := []byte(data[intentFile])
	if len(data) != 3 || len(raw) == 0 || len(raw) > 16<<10 || digest(raw) != data[intentDigest] || data[signerKey] != p.kid {
		return false
	}
	var intent federationIntent
	if json.Unmarshal(raw, &intent) != nil || !clientID.MatchString(intent.ClientID) ||
		intent.ExpiresAt <= now.Unix() || intent.ExpiresAt > now.Add(maxTrust).Unix() ||
		intent != p.intent(selection, intent.ClientID, intent.ExpiresAt) {
		return false
	}
	canonical, err := encodeIntent(intent)
	return err == nil && bytes.Equal(canonical, raw)
}

type discovery struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

type signingKeySet struct {
	Keys []signingJWK `json:"keys"`
}

type signingJWK struct {
	Type      string `json:"kty"`
	Algorithm string `json:"alg"`
	Use       string `json:"use"`
	KeyID     string `json:"kid"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
}

func (api *kubernetesAPI) observeIdentity(ctx context.Context, cfg Config) (publicIdentity, error) {
	var identity publicIdentity
	var start, end discovery
	if err := api.get(ctx, discoveryPath, &start); err != nil {
		return identity, err
	}
	if !validHTTPS(start.Issuer) || start.Issuer == cfg.Federation.Audience || start.JWKSURI != cfg.advertisedJWKS() {
		return identity, errors.New("Kubernetes OIDC discovery has an invalid issuer or JWKS endpoint")
	}
	// The pinned Service and the advertised single backend are the same API.
	// Use its local known path instead of sending the token to a URL from JSON.
	var keys signingKeySet
	if err := api.get(ctx, jwksPath, &keys); err != nil {
		return identity, err
	}
	if len(keys.Keys) != 1 {
		return identity, errors.New("the Kind Kubernetes API must advertise exactly one signing key")
	}
	encoded, err := keys.Keys[0].publicPEM()
	if err != nil {
		return identity, err
	}
	if err := api.get(ctx, discoveryPath, &end); err != nil {
		return identity, err
	}
	if end != start {
		return identity, errors.New("Kubernetes OIDC discovery changed during the observation")
	}
	return publicIdentity{issuer: start.Issuer, kid: keys.Keys[0].KeyID, pem: encoded}, nil
}

func (jwk signingJWK) publicPEM() (string, error) {
	invalid := errors.New("invalid Kind RSA ServiceAccount signing JWK")
	if jwk.Type != "RSA" || jwk.Algorithm != "RS256" || jwk.Use != "sig" ||
		len(jwk.Modulus) > base64.RawURLEncoding.EncodedLen(1024) || len(jwk.Exponent) > 6 || len(jwk.KeyID) != 43 {
		return "", invalid
	}
	modulus, nErr := base64.RawURLEncoding.Strict().DecodeString(jwk.Modulus)
	exponent, eErr := base64.RawURLEncoding.Strict().DecodeString(jwk.Exponent)
	if nErr != nil || eErr != nil || len(modulus) == 0 || len(exponent) == 0 || modulus[0] == 0 || exponent[0] == 0 ||
		base64.RawURLEncoding.EncodeToString(modulus) != jwk.Modulus || base64.RawURLEncoding.EncodeToString(exponent) != jwk.Exponent {
		return "", invalid
	}
	n, e := new(big.Int).SetBytes(modulus), new(big.Int).SetBytes(exponent)
	if n.BitLen() < 2048 || n.Bit(0) == 0 || e.Int64() < 3 || e.Int64() > math.MaxInt32 || e.Bit(0) == 0 {
		return "", invalid
	}
	der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: int(e.Int64())})
	if err != nil {
		return "", invalid
	}
	hash := sha256.Sum256(der)
	if jwk.KeyID != base64.RawURLEncoding.EncodeToString(hash[:]) {
		return "", errors.New("Kubernetes signer kid does not match the public SPKI fingerprint")
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}
