// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

func kindRoot(data string, now time.Time) (*x509.Certificate, error) {
	root, err := trustedKindCA(data, kindPKIRootName, kindPKIRootTTL, 1, now)
	if err != nil || !bytes.Equal(root.RawIssuer, root.RawSubject) || root.CheckSignatureFrom(root) != nil {
		return nil, errors.New("invalid OpenBao platform root")
	}
	return root, nil
}

func kindIntermediate(root *x509.Certificate, data, role string, now time.Time) (*x509.Certificate, error) {
	issuer, err := trustedKindCA(data, "Iori Kind "+role+" CA", kindPKICATTL, 0, now)
	if err != nil || !bytes.Equal(issuer.RawIssuer, root.RawSubject) || !bytes.Equal(issuer.AuthorityKeyId, root.SubjectKeyId) ||
		issuer.NotBefore.Before(root.NotBefore) || !issuer.NotAfter.Before(root.NotAfter) ||
		bytes.Equal(issuer.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) || issuer.CheckSignatureFrom(root) != nil {
		return nil, fmt.Errorf("invalid OpenBao %s issuer", role)
	}
	return issuer, nil
}

func kindDatabaseAnchor(intermediate *x509.Certificate, data string, now time.Time) (*x509.Certificate, error) {
	if intermediate == nil || (intermediate.Subject.CommonName != "Iori Kind kaname-postgres CA" && intermediate.Subject.CommonName != "Iori Kind iori-postgres CA") {
		return nil, errors.New("unexpected database CA")
	}
	return sameKeyAnchor(intermediate, data, now)
}

func sameKeyAnchor(intermediate *x509.Certificate, data string, now time.Time) (*x509.Certificate, error) {
	anchor, err := trustedKindCA(data, intermediate.Subject.CommonName, kindSameKeyAnchorTTL, 0, now)
	if err != nil || !bytes.Equal(anchor.RawIssuer, anchor.RawSubject) || anchor.CheckSignatureFrom(anchor) != nil ||
		!bytes.Equal(anchor.RawSubject, intermediate.RawSubject) || !bytes.Equal(anchor.SubjectKeyId, intermediate.SubjectKeyId) ||
		!bytes.Equal(anchor.RawSubjectPublicKeyInfo, intermediate.RawSubjectPublicKeyInfo) ||
		anchor.NotBefore.Before(intermediate.NotBefore) || !anchor.NotAfter.Before(intermediate.NotAfter) {
		return nil, errors.New("unexpected CA public key, identity or lifetime")
	}
	return anchor, nil
}

// trustManagerPEM encodes a single public anchor as stored by Bundle.
func trustManagerPEM(cert *x509.Certificate) []byte {
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	return bytes.TrimSuffix(encoded, []byte("\n"))
}

func validateKindAnchors(data map[string]string, now time.Time, profile kindPKIProfile) error {
	expected := 1
	root, err := kindRoot(data["root.crt"], now)
	if err != nil {
		return err
	}
	if data["root.crt"] != string(trustManagerPEM(root)) {
		return errors.New("noncanonical OpenBao platform root in trust catalogue")
	}
	seen := make(map[[sha256.Size]byte]bool)
	for _, authority := range profile.authorities() {
		expected++
		issuer, err := kindIntermediate(root, data[authority+".ca.crt"], authority, now)
		if err != nil {
			return err
		}
		if data[authority+".ca.crt"] != string(trustManagerPEM(issuer)) {
			return fmt.Errorf("noncanonical OpenBao %s issuer in trust catalogue", authority)
		}
		if isDatabaseIssuer(authority) {
			expected++
			anchor, err := kindDatabaseAnchor(issuer, data[authority+".anchor.crt"], now)
			if err != nil {
				return err
			}
			if data[authority+".anchor.crt"] != string(trustManagerPEM(anchor)) {
				return fmt.Errorf("noncanonical OpenBao %s anchor in trust catalogue", authority)
			}
		}
		key := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
		if seen[key] {
			return errors.New("OpenBao issuing key shared across roles")
		}
		seen[key] = true
	}
	if len(data) != expected {
		return errors.New("unexpected OpenBao public PKI inventory")
	}
	return nil
}

// VerifyBaoCertificates publishes pins from the same public certificate bytes
// that passed role, usage, lifetime and issuer checks. It never mounts a key.
func VerifyBaoCertificates(ctx context.Context, namespace, profile, rolesSHA256 string) error {
	read := func(name string) ([]byte, error) {
		return readProjected("/var/run/iori/bao-certificates/" + name)
	}
	now := time.Now()
	publications, err := verifiedPublications(namespace, profile, rolesSHA256, now, read)
	if err != nil {
		return err
	}
	if namespace == openBaoNamespace && os.Getenv("IORI_OPENBAO_VERIFY_PUBLIC_TRUST") == "1" {
		if err := verifyOpenBaoTransportAnchors(now, read); err != nil {
			return err
		}
	}
	if namespace == openBaoNamespace && os.Getenv("IORI_OPENBAO_VERIFY_DATABASE_V2") == "1" {
		pins, err := databaseV2EndpointPins(now, read)
		if err != nil {
			return err
		}
		if publications == nil {
			publications = make(map[string]map[string]string)
		}
		publications[databaseV2EndpointMap] = pins
	}
	if len(publications) == 0 {
		return nil
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.String() != host || !usableAPIAddress(ip) {
		return errors.New("invalid Kubernetes Service IP for public key publication")
	}
	api, err := openAPI(host)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	for name, data := range publications {
		if name == cnpgCaptureClientsMap && os.Getenv("IORI_CNPG_VERIFY_CAPTURE_CLIENTS") != "1" {
			continue
		}
		if name == databaseV2EndpointMap || name == databaseAuditClientMap || name == cnpgCaptureClientsMap {
			if err := api.sealPublicTrust(ctx, name, data, nil); err != nil {
				return err
			}
			continue
		}
		if err := api.publishProfilePublicTrust(ctx, name, data, profile); err != nil {
			return err
		}
	}
	return nil
}

// The Vault issuer for the working listener consumes the public leaf and
// intermediate from cert-manager's tls.crt. Including the shared root here
// would broaden trust to the other platform CAs.
func verifyOpenBaoTransportAnchors(now time.Time, read func(string) ([]byte, error)) error {
	rootPEM, rootErr := read("root.crt")
	issuerPEM, issuerErr := read("openbao-server.issuer.crt")
	transportPEM, transportErr := read("openbao-transport.ca.crt")
	if rootErr != nil || issuerErr != nil || transportErr != nil || !bytes.Equal(issuerPEM, transportPEM) {
		return errors.New("OpenBao transport trust does not match its published PKI issuer")
	}
	root, err := kindRoot(string(rootPEM), now)
	if err != nil {
		return err
	}
	issuer, err := kindIntermediate(root, string(issuerPEM), "openbao-server", now)
	if err != nil {
		return err
	}
	bootstrapPEM, bootstrapErr := read("openbao-bootstrap-ca.crt")
	renewalPEM, renewalErr := read("openbao-renewal.ca.crt")
	if bootstrapErr != nil || renewalErr != nil || !bytes.Equal(bytes.TrimSpace(bootstrapPEM), bytes.TrimSpace(renewalPEM)) {
		return errors.New("OpenBao renewal does not use its published bootstrap trust")
	}
	bootstrap, err := x509.ParseCertificate(decodeKindPKIPEM(string(bootstrapPEM), "CERTIFICATE"))
	if err != nil || !bootstrap.BasicConstraintsValid || !bootstrap.IsCA ||
		bootstrap.KeyUsage&x509.KeyUsageCertSign == 0 || bootstrap.CheckSignatureFrom(bootstrap) != nil ||
		bootstrap.Subject.CommonName != "openbao-ca" || now.Before(bootstrap.NotBefore) || !now.Before(bootstrap.NotAfter) ||
		bytes.Equal(bootstrap.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo) ||
		bytes.Equal(bootstrap.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) {
		return errors.New("OpenBao renewal does not have independent valid bootstrap trust")
	}
	chain, err := read("openbao-server.crt")
	if err != nil {
		return err
	}
	leaf, err := OpenBaoServingCertificate(chain, issuerPEM, rootPEM, now)
	if err != nil {
		return err
	}
	canonicalChain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	canonicalChain = append(canonicalChain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw})...)
	if !bytes.Equal(bytes.TrimSpace(chain), bytes.TrimSpace(canonicalChain)) {
		return errors.New("OpenBao serving trust requires the leaf and exactly its intermediate")
	}
	return nil
}

func verifiedPublications(ns, profile, rolesSHA256 string, now time.Time, read func(string) ([]byte, error)) (map[string]map[string]string, error) {
	roles, err := baoCertificateVerificationRoles(ns, profile, rolesSHA256)
	if err != nil {
		return nil, err
	}
	leaves, err := verifyBaoCertificates(roles, now, read)
	if err != nil {
		return nil, err
	}
	if ns == kindPublisherNamespace {
		signer := leaves[kindApplicationPublisherRole.name]
		server := leaves[kindPublisherServer]
		if bytes.Equal(signer.RawSubjectPublicKeyInfo, server.RawSubjectPublicKeyInfo) {
			return nil, errors.New("application publisher signing and TLS identities share a key")
		}
		pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: signer.RawSubjectPublicKeyInfo})
		return map[string]map[string]string{applicationPublisherPublicMap: {applicationPublisherPublicKey: string(pub)}}, nil
	}
	if ns != "prt-kaname" && ns != "prt-iori" {
		return nil, nil
	}
	out := make(map[string]map[string]string)
	pins := make(map[string]string)
	identities := make(map[string]string)
	d5Pins := make(map[string]string)
	seen := make(map[string]bool)
	var qualificationTargetSPKI string
	for _, role := range roles {
		// The proxy also serves database admission and qualification when the
		// database profile is installed. Its existing leaf is the common pin.
		databasePin := role.d5Pin || (role.name == "iori-proxy-server" && profile != ioriBaseCertificateProfile)
		qualificationTarget := role.name == "iori-api-server" && profile == ioriDatabaseCertificateProfile
		if !(role.ed25519 || databasePin || qualificationTarget || role.authority == "proxy-client" || role.authority == "projection-client" || role.name == "kaname-bootstrap-signer" || role.name == "kaname-server") {
			continue
		}
		cert := leaves[role.name]
		hash := digest(cert.RawSubjectPublicKeyInfo)
		if seen[hash] {
			return nil, errors.New("different pinned identities share a key")
		}
		seen[hash] = true
		if role.proofCertificate {
			// The signed withdrawal proof carries the validated leaf certificate.
			continue
		}
		switch {
		case role.name == "kaname-bootstrap-signer":
			pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: cert.RawSubjectPublicKeyInfo})
			out[kanamePublicMap] = map[string]string{kanamePublicDigest: digest(pub)}
		case role.name == "kaname-server":
			out[kanameServerMap] = map[string]string{kanameServerDigest: hash}
		case qualificationTarget:
			qualificationTargetSPKI = hash
		case role.name == cnpgAuditReaderClientName:
			if profile == ioriDatabaseCertificateProfile {
				out[cnpgCaptureClientsMap] = map[string]string{"reader.spki.sha256": hash}
			}
		case role.name == databaseAuditClientName:
			if profile == ioriDatabaseCertificateProfile {
				out[databaseAuditClientMap] = map[string]string{databaseAuditClientSPKI: hash}
			}
		case databasePin:
			d5Pins[role.name+".spki.sha256"] = hash
		case role.authority == "projection-client":
			identities[role.name+".spki.sha256"] = hash
		case role.ed25519:
			pins[role.name+".ed25519"] = base64.RawURLEncoding.EncodeToString(cert.PublicKey.(ed25519.PublicKey))
		default:
			pins[role.name+".spki.sha256"] = hash
		}
	}
	if ns == "prt-iori" {
		if !validIoriPins(pins) || !validProjectionPins(identities) {
			return nil, errors.New("invalid pin inventory for Iori")
		}
		out[ioriPublicMap] = pins
		out[projectionPublicMap] = identities
		if profile == ioriBaseCertificateProfile {
			if len(d5Pins) != 0 {
				return nil, errors.New("unexpected D5 certificate pins in the Iori base profile")
			}
		} else {
			if !validD5CertificatePins(d5Pins, profile) {
				return nil, errors.New("invalid D5 certificate pin inventory for Iori")
			}
			out[d5CertificatePublicMap] = d5Pins
			if profile == ioriDatabaseCertificateProfile {
				clients := out[cnpgCaptureClientsMap]
				caller := d5Pins["iori-proxy-to-database-metadata-client.spki.sha256"]
				wal := d5Pins["iori-proxy-server.spki.sha256"]
				if len(clients) != 1 || !validSPKIHash(clients["reader.spki.sha256"]) || !validSPKIHash(caller) ||
					!validSPKIHash(qualificationTargetSPKI) || !validSPKIHash(wal) {
					return nil, errors.New("missing verified CNPG capture peers")
				}
				clients["verifier.spki.sha256"] = caller
				clients["target-server.spki.sha256"] = qualificationTargetSPKI
				clients["wal-server.spki.sha256"] = wal
			}
		}
	}
	return out, nil
}

func validProjectionPins(data map[string]string) bool {
	seen := make(map[string]bool)
	for _, a := range projectionAccessors {
		hash := data[a.name()+".spki.sha256"]
		if !validSPKIHash(hash) || seen[hash] {
			return false
		}
		seen[hash] = true
	}
	return len(seen) == len(data)
}

func validIoriPins(data map[string]string) bool {
	seen := make(map[string]bool)
	for _, role := range kindPKIRoles {
		if role.namespace != "prt-iori" || role.d5Pin || role.proofCertificate || !(role.ed25519 || role.authority == "proxy-client") {
			continue
		}
		value := data[role.name+".spki.sha256"]
		if role.ed25519 {
			value = data[role.name+".ed25519"]
			public, err := base64.RawURLEncoding.Strict().DecodeString(value)
			if err != nil || len(public) != ed25519.PublicKeySize || len(value) != 43 || bytes.Equal(public, make([]byte, ed25519.PublicKeySize)) {
				return false
			}
		} else if !validSPKIHash(value) {
			return false
		}
		if seen[value] {
			return false
		}
		seen[value] = true
	}
	return len(data) == len(seen) && len(seen) != 0
}

func validD5CertificatePins(data map[string]string, profile string) bool {
	selected, ok := certificateVerificationProfile(profile)
	if !ok || selected == baseKindPKIProfile {
		return false
	}
	seen := make(map[string]bool)
	for _, role := range selected.roles() {
		if role.namespace != "prt-iori" || role.name == databaseAuditClientName || role.name == cnpgAuditReaderClientName || (!role.d5Pin && role.name != "iori-proxy-server") {
			continue
		}
		hash := data[role.name+".spki.sha256"]
		if !validSPKIHash(hash) || seen[hash] {
			return false
		}
		seen[hash] = true
	}
	return len(seen) == len(data) && len(seen) != 0
}

func certificateVerificationProfile(profile string) (kindPKIProfile, bool) {
	switch profile {
	case "":
		return fullKindPKIProfile, true
	case ioriBaseCertificateProfile:
		return baseKindPKIProfile, true
	case ioriDatabaseCertificateProfile:
		return databaseKindPKIProfile, true
	default:
		return 0, false
	}
}

func baoCertificateVerificationRoles(ns, profile, rolesSHA256 string) ([]kindPKIRole, error) {
	selected, ok := certificateVerificationProfile(profile)
	if !ok || (selected == fullKindPKIProfile && rolesSHA256 != "") ||
		(selected != fullKindPKIProfile && ns != "prt-iori") {
		return nil, errors.New("unsupported OpenBao certificate profile for the namespace")
	}
	var roles []kindPKIRole
	for _, role := range selected.roles() {
		if role.namespace == ns {
			roles = append(roles, role)
		}
	}
	if len(roles) == 0 {
		return nil, errors.New("unsupported OpenBao certificate namespace")
	}
	if selected != fullKindPKIProfile {
		names := make([]string, 0, len(roles))
		for _, role := range roles {
			names = append(names, role.name)
		}
		slices.Sort(names)
		names = slices.Compact(names)
		expected := ioriBaseCertificateRoles[:]
		if selected == databaseKindPKIProfile {
			expected = slices.Concat(expected, ioriDatabaseAdditionalCertificateRoles[:])
			slices.Sort(expected)
		}
		if len(names) != len(roles) || !slices.Equal(names, expected) || rolesSHA256 != digest([]byte(strings.Join(names, "\n"))) {
			return nil, fmt.Errorf("OpenBao certificate roles mismatch for %s", profile)
		}
	}
	return roles, nil
}

func verifyBaoCertificates(roles []kindPKIRole, now time.Time, read func(string) ([]byte, error)) (map[string]*x509.Certificate, error) {
	rootPEM, err := read("root.crt")
	if err != nil {
		return nil, errors.New("missing OpenBao platform root")
	}
	root, err := kindRoot(string(rootPEM), now)
	if err != nil {
		return nil, err
	}
	leaves := make(map[string]*x509.Certificate, len(roles))
	for _, role := range roles {
		pinned, err := read(role.name + ".issuer.crt")
		if err != nil {
			return nil, fmt.Errorf("missing %s issuer", role.name)
		}
		issuer, err := kindIntermediate(root, string(pinned), role.authority, now)
		if err != nil {
			return nil, err
		}
		chain, err := read(role.name + ".crt")
		if err != nil {
			return nil, fmt.Errorf("missing %s leaf certificate", role.name)
		}
		if kyvernoLeafOnly(role) && len(decodeKindPKIPEM(string(chain), "CERTIFICATE")) == 0 {
			return nil, fmt.Errorf("%s requires exactly one serving certificate", role.name)
		}
		leaf := verifiedKindLeaf(chain, role, issuer, root, now)
		if leaf == nil {
			return nil, fmt.Errorf("invalid %s leaf certificate or issuer chain", role.name)
		}
		leaves[role.name] = leaf
	}
	return leaves, nil
}

// VerifyLaunchPublisherCertificate checks the carrier signer against the exact
// image-signing intermediate, its Kind root, and the installed leaf profile.
func VerifyLaunchPublisherCertificate(chain []byte, intermediatePEM, rootPEM string, now time.Time) error {
	return verifyPublisherCertificate(chain, intermediatePEM, rootPEM, now, kindLaunchPublisherRole)
}

// VerifyApplicationPublisherCertificate checks the application image signer
// against its exact leaf profile and the pinned OpenBao image-signing chain.
func VerifyApplicationPublisherCertificate(chain []byte, intermediatePEM, rootPEM string, now time.Time) error {
	return verifyPublisherCertificate(chain, intermediatePEM, rootPEM, now, kindApplicationPublisherRole)
}

func verifyPublisherCertificate(chain []byte, intermediatePEM, rootPEM string, now time.Time, role kindPKIRole) error {
	root, err := kindRoot(rootPEM, now)
	if err != nil {
		return err
	}
	issuer, err := kindIntermediate(root, intermediatePEM, role.authority, now)
	if err != nil {
		return err
	}
	if verifiedKindLeaf(chain, role, issuer, root, now) == nil {
		return fmt.Errorf("invalid OpenBao %s signing certificate", role.name)
	}
	return nil
}

func verifiedKindLeaf(chain []byte, role kindPKIRole, issuer, root *x509.Certificate, now time.Time) *x509.Certificate {
	var leaf *x509.Certificate
	for index, rest := 0, bytes.TrimSpace(chain); len(rest) != 0; index++ {
		if index > 2 || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----\n")) {
			return nil
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN")) != 1 {
			return nil
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || index == 1 && !issuer.Equal(cert) || index == 2 && !root.Equal(cert) {
			return nil
		}
		if index == 0 {
			leaf = cert
		}
		rest = bytes.TrimSpace(next)
	}
	return verifiedParsedKindLeaf(leaf, role, issuer, root, now)
}

func verifiedParsedKindLeaf(leaf *x509.Certificate, role kindPKIRole, issuer, root *x509.Certificate, now time.Time) *x509.Certificate {
	if leaf == nil {
		return nil
	}
	if role.ed25519 {
		key, ok := leaf.PublicKey.(ed25519.PublicKey)
		if !ok || len(key) != ed25519.PublicKeySize {
			return nil
		}
	} else if role.operatorRSA {
		key, ok := leaf.PublicKey.(*rsa.PublicKey)
		if !ok || key.N.BitLen() != 2048 || key.E != 65537 {
			return nil
		}
	} else if !kindPKIP256(leaf.PublicKey) {
		return nil
	}
	if leaf.IsCA || !kindPKISubject(leaf.RawSubject, role.commonName) ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.UnknownExtKeyUsage) != 0 ||
		leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 || len(leaf.EmailAddresses) != 0 ||
		leaf.NotAfter.Sub(leaf.NotBefore) > 24*time.Hour+2*time.Minute || leaf.NotAfter.After(issuer.NotAfter) ||
		bytes.Equal(leaf.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo) ||
		bytes.Equal(leaf.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) || !exactKindSANs(leaf, role) {
		return nil
	}
	var usage x509.ExtKeyUsage
	var expected []x509.ExtKeyUsage
	switch {
	case role.codeSigning:
		usage = x509.ExtKeyUsageCodeSigning
		expected = []x509.ExtKeyUsage{usage}
	case role.commonName != "" && !role.databaseUser && !kindCommonNameClient(role):
		usage = x509.ExtKeyUsageAny
	default:
		usage = x509.ExtKeyUsageServerAuth
		if len(role.dns) == 0 {
			usage = x509.ExtKeyUsageClientAuth
		}
		expected = []x509.ExtKeyUsage{usage}
		if role.dualTLS {
			expected = append(expected, x509.ExtKeyUsageClientAuth)
		}
	}
	if !slices.Equal(leaf.ExtKeyUsage, expected) {
		return nil
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}})
	if err != nil || len(chains) != 1 || len(chains[0]) != 2 || !chains[0][1].Equal(issuer) {
		return nil
	}
	return leaf
}

func exactKindSANs(cert *x509.Certificate, role kindPKIRole) bool {
	// Reject GeneralName types that x509.ParseCertificate otherwise ignores.
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var names []asn1.RawValue
		if rest, err := asn1.Unmarshal(ext.Value, &names); err != nil || len(rest) != 0 || len(names) != len(cert.DNSNames)+len(cert.URIs)+len(cert.IPAddresses) {
			return false
		}
	}
	if role.ip != "" {
		if len(cert.IPAddresses) != 1 || len(cert.IPAddresses[0]) != 4 || cert.IPAddresses[0].String() != role.ip {
			return false
		}
	} else if len(cert.IPAddresses) != 0 {
		return false
	}
	if role.uri != "" {
		if len(cert.URIs) != 1 || cert.URIs[0].String() != role.uri {
			return false
		}
	} else if len(cert.URIs) != 0 {
		return false
	}
	dns := slices.Clone(cert.DNSNames)
	slices.Sort(dns)
	return slices.Equal(dns, role.dns)
}
