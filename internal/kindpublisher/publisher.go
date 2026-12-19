// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package kindpublisher publishes signed workload images to the installed Zot registry.
package kindpublisher

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/adapterstage"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

const (
	namespace        = "prt-zot"
	publicationName  = "iori-launch-publisher"
	destinationHost  = "zot.prt-zot.svc.cluster.local:5000"
	destinationRepo  = destinationHost + "/iori/system/iori-launch-init"
	carrierDir       = "/inputs/carrier"
	carrierName      = "iori-launch-init"
	carrierReference = "oci:" + carrierDir + ":" + carrierName
	workMount        = "/work"
	adapterPath      = workMount + "/iori-adapter"
	privateKeyPath   = "/inputs/signer/tls.key"
	certificatePath  = "/inputs/signer/tls.crt"
	signerIssuerPath = "/inputs/signer-trust/ca.crt"
	signerRootPath   = "/inputs/signer-trust/root.crt"
	sourceCA         = "/inputs/source/ca.crt"
	zotCA            = "/inputs/zot/ca.crt"
	zotTokenPath     = "/inputs/zot-identity/token"
	imageField       = "carrier-image"
	publicKeyField   = "publisher-public.pem"
	keyDigestField   = "publisher-key.sha256"
	bundleField      = "signature-bundle.json"
	signatureType    = "https://sigstore.dev/cosign/sign/v1"
	bundleMedia      = "application/vnd.dev.sigstore.bundle.v0.3+json"
)

var (
	errCarrierInput = errors.New("invalid local carrier input")
	projectedJWT    = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	carrierSHA256   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Config фиксирует дайджест OCI-манифеста и IP-адрес Kubernetes Service.
type Config struct {
	Version       int    `json:"version"`
	Action        string `json:"action"`
	CarrierDigest string `json:"carrierDigest,omitempty"`
	APIServiceIP  string `json:"apiServiceIp,omitempty"`
}

func (cfg *Config) UnmarshalJSON(raw []byte) error {
	type fields Config
	var wire struct {
		fields
		Digest json.RawMessage `json:"carrierDigest"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return err
	}
	if wire.Digest != nil {
		if wire.Action == "install-binary" {
			return errors.New("launch publisher binary staging requires its own configuration")
		}
		if err := json.Unmarshal(wire.Digest, &wire.CarrierDigest); err != nil {
			return err
		}
	}
	*cfg = Config(wire.fields)
	return nil
}

func Run(ctx context.Context, cfg Config) error {
	if cfg.Version != 1 {
		return errors.New("invalid launch publisher configuration version")
	}
	switch cfg.Action {
	case "install-binary":
		if cfg.CarrierDigest != "" || cfg.APIServiceIP != "" {
			return errors.New("launch publisher binary staging requires its own configuration")
		}
		return adapterstage.Install(workMount)
	case "publish":
		expected, err := cfg.subject()
		if err != nil {
			return err
		}
		// A retry may find a sealed receipt. It must still verify the local
		// release before using the Kubernetes or Zot identity.
		if err := verifyCarrierInput(ctx, expected.digest); err != nil {
			return errors.Join(errCarrierInput, err)
		}
		destination, err := openDestination(cfg.APIServiceIP)
		if err != nil {
			return err
		}
		defer destination.client.CloseIdleConnections()
		return publish(ctx, destination, expected)
	default:
		return errors.New("invalid launch publisher configuration action")
	}
}

type subject struct {
	source, image, digest, destinationTag string
	referenceAnnotation                   string
}

func (cfg Config) subject() (subject, error) {
	ip, ipErr := netip.ParseAddr(cfg.APIServiceIP)
	if !carrierSHA256.MatchString(cfg.CarrierDigest) ||
		ipErr != nil || ip.String() != cfg.APIServiceIP || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
		return subject{}, errors.New("invalid digest-pinned carrier source or Kubernetes Service pin")
	}
	return subject{digest: cfg.CarrierDigest, image: destinationRepo + "@" + cfg.CarrierDigest,
		destinationTag: destinationRepo + ":carrier-" + strings.TrimPrefix(cfg.CarrierDigest, "sha256:")}, nil
}

func publish(ctx context.Context, destination *destination, expected subject) error {
	current, err := destination.read(ctx)
	if err != nil {
		return err
	}
	tools, closeTools, err := openTooling(kindidentity.VerifyLaunchPublisherCertificate, nil)
	if err != nil {
		return err
	}
	defer closeTools()
	if current.Immutable {
		if !tools.matchesReceipt(expected, current.Data) {
			return errors.New("the sealed carrier receipt differs from this pinned image or signer")
		}
		return tools.verifyPublished(ctx, expected, []byte(current.Data[bundleField]))
	}
	if len(current.Data) != 0 {
		return errors.New("the mutable carrier receipt must be empty before publication")
	}
	data, err := tools.copyAndSign(ctx, expected)
	if err != nil {
		return err
	}
	writeErr := destination.seal(ctx, current, data)
	saved, err := destination.read(ctx)
	if err != nil || !saved.Immutable || saved.Metadata.UID != current.Metadata.UID || !maps.Equal(saved.Data, data) {
		return errors.Join(errors.New("could not confirm the immutable carrier publication receipt"), err, writeErr)
	}
	return nil
}

type certificateVerifier func(chain []byte, intermediatePEM, rootPEM string, now time.Time) error

func publicSigner(rawKey, rawCertificate, issuer, root []byte, now time.Time, verify certificateVerifier) ([]byte, error) {
	invalid := errors.New("the publisher requires a matching OpenBao-issued P-256 PKCS#8 code signing identity")
	block, rest := pem.Decode(rawKey)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 {
		return nil, invalid
	}
	defer clear(block.Bytes)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, invalid
	}
	private, ok := key.(*ecdsa.PrivateKey)
	if !ok || private.Curve != elliptic.P256() {
		return nil, invalid
	}
	pair, err := tls.X509KeyPair(rawCertificate, rawKey)
	if err != nil || pair.Leaf == nil {
		return nil, invalid
	}
	if err := verify(rawCertificate, string(issuer), string(root), now); err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pair.Leaf.RawSubjectPublicKeyInfo}), nil
}

func writeDockerCredential(work string, token []byte) error {
	token = bytes.TrimSpace(token)
	if len(token) > 16<<10 || !projectedJWT.Match(token) {
		return errors.New("invalid projected Zot publisher token")
	}
	credential := append([]byte("zot:"), token...)
	defer clear(credential)
	docker := struct {
		Auths map[string]map[string]string `json:"auths"`
	}{Auths: map[string]map[string]string{destinationHost: {"auth": base64.StdEncoding.EncodeToString(credential)}}}
	raw, err := json.Marshal(docker)
	if err != nil {
		return errors.New("could not stage the Zot publisher identity")
	}
	defer clear(raw)
	if os.WriteFile(filepath.Join(work, "docker", "config.json"), raw, 0600) != nil {
		return errors.New("could not stage the Zot publisher identity")
	}
	return nil
}

func hashBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
