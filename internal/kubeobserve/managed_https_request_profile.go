// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"slices"
	"time"
)

func (p *ManagedHTTPSRoute) checkRequestProfile(raw json.RawMessage) (*x509.CertificateRequest, error) {
	var spec struct {
		IssuerRef managedHTTPSIssuerRef `json:"issuerRef"`
		Request   []byte                `json:"request"`
		Duration  string                `json:"duration"`
		Usages    []string              `json:"usages"`
		IsCA      bool                  `json:"isCA"`
		Username  string                `json:"username"`
		UID       string                `json:"uid"`
		// The cert-manager webhook copies these attributes of the requester.
		Groups []string            `json:"groups"`
		Extra  map[string][]string `json:"extra"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&spec) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return nil, fmt.Errorf("%w: CertificateRequest spec", ErrManagedHTTPSMismatch)
	}
	requester := p.profile.CertificateRequester
	if spec.IssuerRef != p.issuerRef() || spec.Username != "system:serviceaccount:"+requester.Namespace+":"+requester.Name ||
		spec.UID != requester.UID || spec.IsCA {
		return nil, fmt.Errorf("%w: CertificateRequest identity", ErrManagedHTTPSMismatch)
	}
	duration, err := time.ParseDuration(spec.Duration)
	if err != nil || duration != 24*time.Hour || len(spec.Usages) != 2 ||
		!slices.Contains(spec.Usages, "digital signature") || !slices.Contains(spec.Usages, "server auth") {
		return nil, fmt.Errorf("%w: CertificateRequest duration or usages", ErrManagedHTTPSMismatch)
	}
	block, rest := pem.Decode(spec.Request)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(rest) != 0 ||
		!bytes.Equal(spec.Request, pem.EncodeToMemory(block)) {
		return nil, fmt.Errorf("%w: CertificateRequest PEM", ErrManagedHTTPSMismatch)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: CertificateRequest PKCS#10", ErrManagedHTTPSMismatch)
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() || csr.SignatureAlgorithm != x509.ECDSAWithSHA256 || csr.CheckSignature() != nil {
		return nil, fmt.Errorf("%w: CertificateRequest key or signature", ErrManagedHTTPSMismatch)
	}
	if !matchesManagedHTTPSRequest(csr, p.hostname) {
		return nil, fmt.Errorf("%w: CertificateRequest signed profile", ErrManagedHTTPSMismatch)
	}
	return csr, nil
}

func matchesManagedHTTPSRequest(csr *x509.CertificateRequest, hostname string) bool {
	// cert-manager v1.21.3 GenerateCSR emits these three extensions in this
	// order for our Certificate. An empty subject makes SAN critical, and
	// the installed defaults encode usages and omit BasicConstraints.
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(hostname)}})
	if err != nil {
		return false
	}
	keyUsage, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}) // digitalSignature
	if err != nil {
		return false
	}
	extendedKeyUsage, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}}) // id-kp-serverAuth
	if err != nil {
		return false
	}
	publicKey, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return false
	}

	// crypto/x509 extracts only the first value of each PKCS#9 extension
	// request and skips unrecognized attributes. Match the complete DER to
	// enforce one extension request value, the empty subject and no extras.
	type extensionRequest struct {
		ID     asn1.ObjectIdentifier
		Values [][]pkix.Extension `asn1:"set"`
	}
	type certificationRequestInfo struct {
		Version    int
		Subject    pkix.RDNSequence
		PublicKey  asn1.RawValue
		Attributes []extensionRequest `asn1:"tag:0"`
	}
	want, err := asn1.Marshal(struct {
		Info      certificationRequestInfo
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		Info: certificationRequestInfo{
			PublicKey: asn1.RawValue{FullBytes: publicKey},
			Attributes: []extensionRequest{{
				ID: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}, // extensionRequest
				Values: [][]pkix.Extension{{
					{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Critical: true, Value: san},
					{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: keyUsage},
					{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: extendedKeyUsage},
				}},
			}},
		},
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}, // ecdsa-with-SHA256
		Signature: asn1.BitString{Bytes: csr.Signature, BitLength: 8 * len(csr.Signature)},
	})
	return err == nil && bytes.Equal(want, csr.Raw)
}
