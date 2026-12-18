// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"time"
)

const openBaoConfigMaps = "/api/v1/namespaces/" + openBaoNamespace + "/configmaps/"
const openBaoCAPath = openBaoConfigMaps + "openbao-ca"

const kanamePublicMap = "bao-certificates-public"
const kanamePublicDigest = "bootstrap-public.sha256"
const kanameServerMap = "kaname-server-public"
const kanameServerDigest = "kaname-server.spki.sha256"
const ioriPublicMap = "iori-certificates-public"
const d5CertificatePublicMap = "iori-d5-certificates-public"
const projectionPublicMap = "iori-projection-public"
const projectionProfileMap = "openbao-iori-projection-cert-profile"
const vaultReceiptMap = "iori-api-oauth-vault-receipt"
const applicationPublisherPublicMap = "application-publisher-public"
const applicationPublisherPublicKey = "publisher-public.pem"

var kanamePublicDigestPattern = regexp.MustCompile("^[a-f0-9]{64}$")

func validSPKIHash(value string) bool {
	return kanamePublicDigestPattern.MatchString(value) && value != "0000000000000000000000000000000000000000000000000000000000000000"
}

func publicTrustTarget(name string) (namespace, release, path string) {
	switch name {
	case "openbao-ca", "openbao-bootstrap-ca", "openbao-pki", platformLoginMap:
		return openBaoNamespace, "openbao", openBaoConfigMaps + name
	case kanamePublicMap, kanameServerMap:
		return "prt-kaname", "kaname", "/api/v1/namespaces/prt-kaname/configmaps/" + name
	case ioriPublicMap, projectionPublicMap, d5CertificatePublicMap:
		return "prt-iori", "iori", "/api/v1/namespaces/prt-iori/configmaps/" + name
	case applicationPublisherPublicMap:
		return kindPublisherNamespace, "application-publisher", "/api/v1/namespaces/" + kindPublisherNamespace + "/configmaps/" + name
	case vaultReceiptMap:
		return "prt-iori", "iori", vaultAuthorizationReceiptPath
	case projectionProfileMap:
		return "prt-iori", "iori", "/api/v1/namespaces/prt-iori/configmaps/" + name
	default:
		return "", "", ""
	}
}

func openBaoCARoots(bundle []byte, now time.Time) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	remaining := bytes.TrimSpace(bundle)
	if len(remaining) == 0 {
		return nil, errors.New("OpenBao public TLS CA bundle is empty")
	}
	for len(remaining) != 0 {
		const begin = "-----BEGIN CERTIFICATE-----"
		const end = "\n-----END CERTIFICATE-----"
		endIndex := bytes.Index(remaining, []byte(end))
		if !bytes.HasPrefix(remaining, []byte(begin+"\n")) || endIndex < 0 {
			return nil, errors.New("OpenBao public TLS CA bundle must contain only PEM certificates")
		}
		encoded := remaining[:endIndex+len(end)]
		block, rest := pem.Decode(encoded)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 ||
			bytes.Contains(encoded[len(begin):], []byte("-----BEGIN")) {
			return nil, errors.New("invalid PEM certificate in the OpenBao public TLS CA bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 ||
			now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return nil, errors.New("invalid CA certificate in the OpenBao public TLS CA bundle")
		}
		roots.AddCert(cert)
		remaining = bytes.TrimSpace(remaining[len(encoded):])
	}
	return roots, nil
}

func (api *kubernetesAPI) readPublicTrust(ctx context.Context, name string) (publishedConfigMap, error) {
	var cm publishedConfigMap
	namespace, release, path := publicTrustTarget(name)
	if path == "" {
		return publishedConfigMap{}, errors.New("invalid public trust destination")
	}
	if err := api.get(ctx, path, &cm); err != nil {
		return publishedConfigMap{}, err
	}
	m := cm.Metadata
	if cm.Kind != "ConfigMap" || cm.APIVersion != "v1" || m.Name != name || m.Namespace != namespace ||
		m.UID == "" || m.ResourceVersion == "" || m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 ||
		m.Labels["app.kubernetes.io/managed-by"] != "Helm" || m.Annotations["meta.helm.sh/release-name"] != release ||
		m.Annotations["meta.helm.sh/release-namespace"] != namespace || len(cm.BinaryData) != 0 {
		return publishedConfigMap{}, errors.New("unexpected owner or type for the OpenBao public CA ConfigMap")
	}
	return cm, nil
}

func (api *kubernetesAPI) publishOpenBaoCA(ctx context.Context, bundle []byte) error {
	return api.publishPublicTrust(ctx, "openbao-ca", map[string]string{"ca.crt": string(bundle)})
}

func (api *kubernetesAPI) publishPublicTrust(ctx context.Context, name string, data map[string]string) error {
	if name == kanamePublicMap {
		if len(data) != 1 || !kanamePublicDigestPattern.MatchString(data[kanamePublicDigest]) {
			return errors.New("invalid public Kaname key digest")
		}
	} else if name == kanameServerMap {
		if len(data) != 1 || !validSPKIHash(data[kanameServerDigest]) {
			return errors.New("invalid public Kaname TLS pin")
		}
	} else if name == projectionPublicMap {
		if !validProjectionPins(data) {
			return errors.New("invalid public projection pins")
		}
	} else if name == projectionProfileMap {
		if len(data) != 1 || !validAuthorizationProfile(data["profile.json"]) {
			return errors.New("invalid OpenBao profile receipt")
		}
	} else if name == d5CertificatePublicMap {
		if !validD5CertificatePins(data) {
			return errors.New("invalid public D5 certificate pins")
		}
	} else if name == ioriPublicMap {
		if !validIoriPins(data) {
			return errors.New("invalid public Iori pins")
		}
	} else if name == applicationPublisherPublicMap {
		if len(data) != 1 || !validApplicationPublisherPublicPEM(data[applicationPublisherPublicKey]) {
			return errors.New("invalid public application publisher key")
		}
	} else if name == "openbao-pki" {
		if err := validateKindAnchors(data, time.Now()); err != nil {
			return err
		}
	} else if (name != "openbao-ca" && name != "openbao-bootstrap-ca") || len(data) != 1 || data["ca.crt"] == "" {
		return errors.New("invalid public trust publication")
	} else if _, err := openBaoCARoots([]byte(data["ca.crt"]), time.Now()); err != nil {
		return err
	}
	return api.sealPublicTrust(ctx, name, data, nil)
}

func (api *kubernetesAPI) sealPublicTrust(ctx context.Context, name string, data, pins map[string]string) error {
	current, err := api.readPublicTrust(ctx, name)
	if err != nil {
		return err
	}
	matches := func(cm publishedConfigMap) bool {
		for key, value := range pins {
			if cm.Metadata.Annotations[key] != value {
				return false
			}
		}
		return cm.Immutable && maps.Equal(cm.Data, data)
	}
	if name == projectionProfileMap && current.Metadata.Labels["iori.pro-robotech.io/installation-id"] != platformInstallationID {
		return errors.New("incorrect OpenBao profile installation")
	}
	if matches(current) {
		return nil
	}
	if current.Immutable || len(current.Data) != 0 {
		return errors.New("the OpenBao public CA ConfigMap already contains a different publication")
	}
	metadata := map[string]any{"uid": current.Metadata.UID, "resourceVersion": current.Metadata.ResourceVersion}
	if len(pins) > 0 {
		for key := range pins {
			if _, present := current.Metadata.Annotations[key]; present {
				return errors.New("reserved public profile already has authority annotations")
			}
		}
		metadata["annotations"] = pins
	}
	payload, err := json.Marshal(map[string]any{
		"metadata":  metadata,
		"immutable": true,
		"data":      data,
	})
	if err != nil {
		return errors.New("could not prepare the OpenBao public CA publication")
	}
	_, _, path := publicTrustTarget(name)
	writeErr := api.request(ctx, http.MethodPatch, path, payload, nil)
	saved, err := api.readPublicTrust(ctx, name)
	if err != nil || saved.Metadata.UID != current.Metadata.UID || saved.Metadata.ResourceVersion == current.Metadata.ResourceVersion || !matches(saved) {
		return errors.Join(errors.New("could not confirm the OpenBao public CA publication"), writeErr, err)
	}
	return nil
}

func validApplicationPublisherPublicPEM(data string) bool {
	der := decodeKindPKIPEM(data, "PUBLIC KEY")
	key, err := x509.ParsePKIXPublicKey(der)
	return err == nil && kindPKIP256(key) && data == string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
