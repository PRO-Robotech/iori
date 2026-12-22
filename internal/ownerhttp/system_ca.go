// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// The pod spec pins DER fingerprints independently of the trust-manager
// volume. A bundle update alone cannot enable a second key.
const (
	systemCARotationEnv = "IORI_SYSTEM_CA_ROTATION"
	maxSystemCAOverlap  = time.Hour
)

type systemCARotation struct {
	From     time.Time `json:"from"`
	Next     string    `json:"next"`
	Previous string    `json:"previous"`
	Until    time.Time `json:"until"`
}

func systemRotation() (*systemCARotation, error) {
	raw, ok := os.LookupEnv(systemCARotationEnv)
	if !ok {
		return nil, nil
	}
	var r systemCARotation
	if len(raw) > 512 || !jwsv1.DecodeCanonical([]byte(raw), &r) ||
		r.From.Location() != time.UTC || r.Until.Location() != time.UTC ||
		!r.Until.After(r.From) || r.Until.Sub(r.From) > maxSystemCAOverlap || r.Previous == r.Next {
		return nil, ErrInvalidConfig
	}
	for _, pin := range []string{r.Next, r.Previous} {
		digest, err := hex.DecodeString(pin)
		if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != pin {
			return nil, ErrInvalidConfig
		}
	}
	return &r, nil
}

func (r *systemCARotation) allow(cert *x509.Certificate, now time.Time) (active, known bool) {
	if r == nil {
		return true, true
	}
	sum := sha256.Sum256(cert.Raw)
	switch hex.EncodeToString(sum[:]) {
	case r.Previous:
		return now.Before(r.Until), true
	case r.Next:
		return !now.Before(r.From), true
	}
	return false, false
}

// SystemRoots accepts one self-signed system CA. Only a scheduled rotation
// may admit two versions of the same issuer. Host roots and subordinate
// issuers are excluded. A stale projection cannot extend an overlap.
func SystemRoots(raw []byte, now time.Time) (*x509.CertPool, error) {
	rotation, err := systemRotation()
	if err != nil || now.IsZero() {
		return nil, ErrInvalidConfig
	}
	pool := x509.NewCertPool()
	var first *x509.Certificate
	added := false
	for raw = bytes.TrimSpace(raw); len(raw) != 0; {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			!bytes.Equal(bytes.TrimSpace(raw[:len(raw)-len(rest)]), bytes.TrimSpace(pem.EncodeToMemory(block))) {
			return nil, ErrInvalidConfig
		}
		root, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !root.IsCA || !root.BasicConstraintsValid || root.KeyUsage&x509.KeyUsageCertSign == 0 ||
			!bytes.Equal(root.RawSubject, root.RawIssuer) || root.CheckSignatureFrom(root) != nil {
			return nil, ErrInvalidConfig
		}
		raw = bytes.TrimSpace(rest)
		if first != nil && (rotation == nil || len(raw) != 0 || !bytes.Equal(first.RawSubject, root.RawSubject) ||
			bytes.Equal(first.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo)) {
			return nil, ErrInvalidConfig
		}
		first = root
		active, known := rotation.allow(root, now)
		if !known || (active && (now.Before(root.NotBefore) || !now.Before(root.NotAfter))) {
			return nil, ErrInvalidConfig
		}
		if active {
			// Go supplies the chain below the candidate root. The system CA
			// issues leaves directly, even during a key transition.
			pool.AddCertWithConstraint(root, func(below []*x509.Certificate) error {
				if len(below) != 1 || below[0] == nil || below[0].IsCA {
					return ErrInvalidConfig
				}
				return nil
			})
			added = true
		}
	}
	if !added {
		return nil, ErrInvalidConfig
	}
	return pool, nil
}

// SystemChainAt rechecks the cutoff on an already-established connection.
// TLS handshake verification may predate the end of the overlap.
func SystemChainAt(state tls.ConnectionState, now time.Time) bool {
	return !SystemChainDeadline(state, now).IsZero()
}

// SystemChainDeadline bounds reuse of a verified channel by the earliest
// certificate expiry or the scheduled retirement of its signing key.
// A zero deadline means that the channel is already ineligible.
func SystemChainDeadline(state tls.ConnectionState, now time.Time) time.Time {
	if len(state.PeerCertificates) == 0 {
		return time.Time{}
	}
	return SystemIdentityDeadline(state.PeerCertificates[0], state.VerifiedChains, now)
}

// SystemIdentityDeadline applies the same lifetime limit to a local identity
// after x509.Verify and to the remote peer of a verified channel.
func SystemIdentityDeadline(leaf *x509.Certificate, chains [][]*x509.Certificate, now time.Time) time.Time {
	return identityDeadline(leaf, chains, now, false)
}

// GatewayChainDeadline is only for public HTTPS endpoints verified against
// their own configured roots and DNS name. A gateway may also use the system
// CA. A verified chain ending at a scheduled root must obey its cutoff even
// if the gateway trust volume still contains the retiring certificate.
func GatewayChainDeadline(state tls.ConnectionState, now time.Time) time.Time {
	if len(state.PeerCertificates) == 0 {
		return time.Time{}
	}
	return identityDeadline(state.PeerCertificates[0], state.VerifiedChains, now, true)
}

func identityDeadline(leaf *x509.Certificate, chains [][]*x509.Certificate, now time.Time, allowGatewayRoots bool) time.Time {
	rotation, err := systemRotation()
	if err != nil || leaf == nil {
		return time.Time{}
	}
	for _, chain := range chains {
		if len(chain) == 0 || chain[0] == nil || !chain[0].Equal(leaf) || !CertificateChainValidAt(chain, now) {
			continue
		}
		deadline := chain[0].NotAfter
		for _, cert := range chain[1:] {
			if cert.NotAfter.Before(deadline) {
				deadline = cert.NotAfter
			}
		}
		if rotation != nil {
			root := chain[len(chain)-1]
			active, known := rotation.allow(root, now)
			if allowGatewayRoots && !known {
				return deadline
			}
			if len(chain) != 2 || !active {
				continue
			}
			pin := sha256.Sum256(root.Raw)
			if hex.EncodeToString(pin[:]) == rotation.Previous && rotation.Until.Before(deadline) {
				deadline = rotation.Until
			}
		}
		if now.Before(deadline) {
			return deadline
		}
	}
	return time.Time{}
}
