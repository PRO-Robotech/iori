// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsgrant

import (
	"crypto/ed25519"
	"crypto/x509"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// SigningIdentity is the Gateway operation signer. Its key is never mounted
// by the API or Proxy and is separate from the TLS client credential.
const SigningIdentity = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-gateway/signing"

// SigningPublicKey accepts a leaf from the installed public projection only.
// The system CA signs it directly. A workload client, server, intermediate or
// unrelated code-signing certificate under that same root cannot sign calls.
func SigningPublicKey(der []byte, roots *x509.CertPool, now time.Time) (ed25519.PublicKey, bool) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil || roots == nil || !ownerhttp.MatchesOnlyURI(leaf, SigningIdentity) ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 ||
		leaf.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning || len(leaf.UnknownExtKeyUsage) != 0 ||
		len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.EmailAddresses) != 0 ||
		!now.Before(leaf.NotAfter) {
		return nil, false
	}
	public, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return nil, false
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
	if err != nil || len(chains) != 1 || len(chains[0]) != 2 {
		return nil, false
	}
	root := chains[0][1]
	if !root.IsCA || root.CheckSignatureFrom(root) != nil {
		return nil, false
	}
	return public, true
}
