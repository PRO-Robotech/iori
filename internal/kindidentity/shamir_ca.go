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

var kanamePublicDigestPattern = regexp.MustCompile("^[a-f0-9]{64}$")

func publicTrustTarget(name string) (namespace, release, path string) {
	switch name {
	case "openbao-ca", "openbao-pki":
		return openBaoNamespace, "openbao-materials", openBaoConfigMaps + name
	case kanamePublicMap:
		return "prt-kaname", "bao-certificates", "/api/v1/namespaces/prt-kaname/configmaps/" + name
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
	} else if name == "openbao-pki" {
		if err := validateKindAnchors(data, time.Now()); err != nil {
			return err
		}
	} else if name != "openbao-ca" || len(data) != 1 || data["ca.crt"] == "" {
		return errors.New("invalid public trust publication")
	} else if _, err := openBaoCARoots([]byte(data["ca.crt"]), time.Now()); err != nil {
		return err
	}
	current, err := api.readPublicTrust(ctx, name)
	if err != nil {
		return err
	}
	matches := func(cm publishedConfigMap) bool {
		return cm.Immutable && maps.Equal(cm.Data, data)
	}
	if matches(current) {
		return nil
	}
	if current.Immutable || len(current.Data) != 0 {
		return errors.New("the OpenBao public CA ConfigMap already contains a different publication")
	}
	payload, err := json.Marshal(map[string]any{
		"metadata":  map[string]string{"uid": current.Metadata.UID, "resourceVersion": current.Metadata.ResourceVersion},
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
