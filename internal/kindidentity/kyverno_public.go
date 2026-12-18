// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

const kyvernoProfileNamespace = "prt-kyverno"

type kyvernoPublicCA struct {
	authority   string
	secretName  string
	certificate []byte
}

func verifiedKyvernoPublicCAs(now time.Time, read func(string) ([]byte, error)) ([]kyvernoPublicCA, error) {
	rootPEM, err := read("root.crt")
	if err != nil {
		return nil, errors.New("missing OpenBao platform root for the Kyverno profile")
	}
	root, err := kindRoot(string(rootPEM), now)
	if err != nil {
		return nil, err
	}
	authorities := []kyvernoPublicCA{
		{authority: "kyverno-admission", secretName: "iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca"},
		{authority: "kyverno-cleanup", secretName: "kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca"},
	}
	seen := make(map[string]bool, len(authorities))
	for i, ca := range authorities {
		issuerPEM, err := read(ca.authority + ".ca.crt")
		if err != nil {
			return nil, fmt.Errorf("missing OpenBao issuer for %s", ca.authority)
		}
		issuer, err := kindIntermediate(root, string(issuerPEM), ca.authority, now)
		if err != nil {
			return nil, err
		}
		canonical := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw})
		if !bytes.Equal(issuerPEM, canonical) {
			return nil, fmt.Errorf("OpenBao issuer for %s must be a single canonical PEM certificate", ca.authority)
		}
		key := string(issuer.RawSubjectPublicKeyInfo)
		if seen[key] {
			return nil, errors.New("OpenBao Kyverno issuing key shared across roles")
		}
		seen[key] = true
		authorities[i].certificate = canonical
	}
	return authorities, nil
}
