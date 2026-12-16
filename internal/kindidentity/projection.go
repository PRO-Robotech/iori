// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"time"
)

const (
	certificateRelease = "iori-kind-certificates"
	certificateDir     = "/var/run/iori/issued"
)

type ProjectionConfig struct {
	Version      int    `json:"version"`
	APIServiceIP string `json:"apiServiceIp"`
	Namespace    string `json:"namespace"`
}

type projectionSpec struct {
	issuer  string
	keys    map[string]string
	signers []string
	pins    []string
	secret  string
}

// One certificate-backed input per purpose. Deployment settings cannot add
// recipients, change the output format, or select another namespace's keys.
func projectionFor(namespace string) (projectionSpec, error) {
	switch namespace {
	case "prt-iori":
		return projectionSpec{issuer: "iori-signing-ca", secret: "iori-kind-runtime",
			keys: map[string]string{"preconditions": "preconditions-v1.key", "cursors": "cursors-v1.key",
				"vault-digests": "vault-digests-v1.key", "cli-session": "cli-session-v1.key", "vault-route-body": "vault-route-body.key"},
			signers: []string{"api-route-proof", "vault-projection-proof-signing", "delivery-proof", "workload-owner"},
			pins:    []string{"wal-owner", "api", "registry-owner", "projection-proof", "workload-fence", "workload-guard", "workload-delivery", "vault-route"}}, nil
	case "prt-kaname":
		return projectionSpec{issuer: "kaname-signing-ca", secret: "kaname-authn",
			keys: map[string]string{"jwks-encryption": "jwks-encryption-key-hex", "second-factor-encryption": "second-factor-encryption-key-hex"}}, nil
	case "prt-envoy":
		return projectionSpec{issuer: "envoy-signing-ca", secret: "envoy-oidc-hmac", keys: map[string]string{"envoy-oidc": "hmac-secret"}}, nil
	case "prt-openbao":
		return projectionSpec{pins: []string{"openbao"}}, nil
	case "prt-cnpg":
		return projectionSpec{pins: []string{"cnpg-webhook"}}, nil
	case "prt-zot":
		return projectionSpec{pins: []string{"zot"}}, nil
	default:
		return projectionSpec{}, errors.New("invalid cert-manager projection namespace")
	}
}

type projectedFiles map[string][]byte

func (f projectedFiles) wipe() {
	for _, b := range f {
		clear(b)
	}
}

func readCertificate(dir, role string, now time.Time) (*x509.Certificate, error) {
	raw, err := readProjected(filepath.Join(dir, role+".crt"))
	if err != nil {
		return nil, fmt.Errorf("missing %s certificate", role)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("invalid %s certificate encoding", role)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return nil, fmt.Errorf("invalid or expired %s certificate", role)
	}
	return c, nil
}

func signingCertificate(dir, role string, ca *x509.Certificate, now time.Time) (*x509.Certificate, error) {
	c, err := readCertificate(dir, role, now)
	if err != nil {
		return nil, err
	}
	if c.IsCA || c.KeyUsage != x509.KeyUsageDigitalSignature || c.Subject.CommonName != role ||
		len(c.UnhandledCriticalExtensions) != 0 || len(c.ExtKeyUsage) != 0 || len(c.UnknownExtKeyUsage) != 0 ||
		c.CheckSignatureFrom(ca) != nil || !bytes.Equal(c.RawIssuer, ca.RawSubject) {
		return nil, fmt.Errorf("wrong issuer, role or usage for %s", role)
	}
	return c, nil
}

func issuedKey(dir, role string, ca *x509.Certificate, now time.Time) (ed25519.PrivateKey, error) {
	c, err := signingCertificate(dir, role, ca, now)
	if err != nil {
		return nil, err
	}
	raw, err := readProjected(filepath.Join(dir, role+".key"))
	if err != nil {
		return nil, fmt.Errorf("missing %s signing key", role)
	}
	defer clear(raw)
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("invalid %s PKCS8 encoding", role)
	}
	defer clear(block.Bytes)
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := value.(ed25519.PrivateKey)
	if !ok || err != nil || !key.Public().(ed25519.PublicKey).Equal(c.PublicKey) {
		clear(key)
		return nil, fmt.Errorf("invalid %s signing key pair", role)
	}
	return key, nil
}

func projectionFiles(cfg ProjectionConfig, spec projectionSpec, dir string, now time.Time) (map[string]projectedFiles, error) {
	records := map[string]projectedFiles{}
	output := projectedFiles{}
	if spec.secret != "" {
		records[spec.secret] = output
	}
	success := false
	defer func() {
		if !success {
			for _, rec := range records {
				rec.wipe()
			}
		}
	}()
	for _, role := range spec.pins {
		c, err := readCertificate(dir, role, now)
		if err != nil {
			return nil, err
		}
		if c.IsCA || !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
			return nil, fmt.Errorf("invalid server certificate for %s", role)
		}
		output[role+".spki"] = []byte(digest(c.RawSubjectPublicKeyInfo))
	}
	if spec.issuer == "" {
		return records, nil
	}
	ca, err := readCertificate(dir, spec.issuer, now)
	if err != nil {
		return nil, err
	}
	if !ca.IsCA || ca.Subject.CommonName != spec.issuer || ca.CheckSignatureFrom(ca) != nil || !slices.Contains(ca.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
		return nil, errors.New("invalid certificate projection signing authority")
	}
	used := map[string]bool{}
	roles := append(slices.Sorted(maps.Keys(spec.keys)), spec.signers...)
	for _, role := range roles {
		key, err := issuedKey(dir, role, ca, now)
		if err != nil {
			return nil, err
		}
		pub := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
		seed := key.Seed()
		clear(key)
		if used[pub] {
			clear(seed)
			return nil, errors.New("cert-manager key is shared across distinct roles")
		}
		used[pub] = true
		filename, symmetric := spec.keys[role]
		if !symmetric {
			records["iori-kind-"+role+"-seed"] = projectedFiles{"seed": seed, "public": []byte(pub)}
			continue
		}
		// Bind the result to the protocol and purpose, never to a serial
		// number, validity period or Secret UID that can change on renewal.
		material, err := hkdf.Key(sha256.New, seed, nil, "iori.pro-robotech.io/keys/v1/"+cfg.Namespace+"/"+role, 32)
		clear(seed)
		if err != nil {
			return nil, errors.New("could not derive application key")
		}
		if cfg.Namespace == "prt-kaname" {
			output[filename] = []byte(hex.EncodeToString(material))
			clear(material)
		} else {
			output[filename] = material
		}
	}
	if cfg.Namespace == "prt-kaname" {
		c, err := signingCertificate(dir, "kaname-bootstrap-signer", ca, now)
		if err != nil {
			return nil, err
		}
		pub, ok := c.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return nil, errors.New("invalid Kaname bootstrap public key")
		}
		output["bootstrap-public.sha256"] = []byte(digest(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: c.RawSubjectPublicKeyInfo})))
	}
	success = true
	return records, nil
}

type projectionSecret struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   configMetadata `json:"metadata"`
	Type       string         `json:"type"`
	Immutable  bool           `json:"immutable,omitempty"`
	Data       projectedFiles `json:"data,omitempty"`
}

func (api *kubernetesAPI) readProjection(ctx context.Context, namespace, name, path string) (projectionSecret, error) {
	var s projectionSecret
	if err := api.get(ctx, path, &s); err != nil {
		return s, err
	}
	m := s.Metadata
	if s.APIVersion != "v1" || s.Kind != "Secret" || s.Type != "Opaque" || m.UID == "" || m.ResourceVersion == "" || m.DeletionTimestamp != nil ||
		m.Name != name || m.Namespace != namespace || m.Annotations["meta.helm.sh/release-name"] != certificateRelease ||
		m.Annotations["meta.helm.sh/release-namespace"] != namespace || m.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		m.Annotations["iori.pro-robotech.io/key-source"] != "cert-manager.io" {
		s.Data.wipe()
		return projectionSecret{}, errors.New("unexpected owner or type for the projected Secret")
	}
	return s, nil
}

func (api *kubernetesAPI) sealProjection(ctx context.Context, namespace, name string, files projectedFiles) error {
	path := "/api/v1/namespaces/" + namespace + "/secrets/" + name
	current, err := api.readProjection(ctx, namespace, name, path)
	if err != nil {
		return err
	}
	defer current.Data.wipe()
	if current.Immutable {
		if maps.EqualFunc(current.Data, files, bytes.Equal) {
			return nil
		}
		return errors.New("sealed application keys differ from cert-manager issuance")
	}
	if len(current.Data) != 0 {
		return errors.New("refusing to replace unsealed application keys")
	}
	payload, err := json.Marshal(struct {
		Metadata  map[string]string `json:"metadata"`
		Immutable bool              `json:"immutable"`
		Data      projectedFiles    `json:"data"`
	}{map[string]string{"uid": current.Metadata.UID, "resourceVersion": current.Metadata.ResourceVersion}, true, files})
	if err != nil {
		return errors.New("could not encode key projection")
	}
	defer clear(payload)
	writeErr := api.request(ctx, http.MethodPatch, path, payload, nil)
	saved, err := api.readProjection(ctx, namespace, name, path)
	defer saved.Data.wipe()
	if err != nil || saved.Metadata.UID != current.Metadata.UID || !saved.Immutable || !maps.EqualFunc(saved.Data, files, bytes.Equal) {
		return errors.Join(errors.New("could not verify sealed application keys"), writeErr, err)
	}
	return nil
}

// ProjectKeys only converts cert-manager-issued inputs. It never creates keys.
func ProjectKeys(ctx context.Context, cfg ProjectionConfig) error {
	addr, err := netip.ParseAddr(cfg.APIServiceIP)
	if err != nil || !usableAPIAddress(addr) || addr.String() != cfg.APIServiceIP || cfg.Version != 1 {
		return errors.New("invalid cert-manager projection configuration")
	}
	spec, err := projectionFor(cfg.Namespace)
	if err != nil {
		return err
	}
	records, err := projectionFiles(cfg, spec, certificateDir, time.Now())
	if err != nil {
		return err
	}
	for _, r := range records {
		defer r.wipe()
	}
	if len(records) == 0 {
		return nil
	}
	api, err := openAPI(cfg.APIServiceIP)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	for _, name := range slices.Sorted(maps.Keys(records)) {
		if err := api.sealProjection(ctx, cfg.Namespace, name, records[name]); err != nil {
			return fmt.Errorf("seal %s: %w", name, err)
		}
	}
	return nil
}
