// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/x509"
	"os"
	"testing"
	"time"
)

func TestKyvernoPublicCAsTrustOnlyTheirOpenBaoIssuers(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	rootKey := kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	admissionKey, cleanupKey := kindPKITestKey(t), kindPKITestKey(t)
	admission := kindPKITestCA(t, "Iori Kind kyverno-admission CA", 2, 0, now, kindPKICATTL, admissionKey, root, rootKey)
	cleanup := kindPKITestCA(t, "Iori Kind kyverno-cleanup CA", 3, 0, now, kindPKICATTL, cleanupKey, root, rootKey)
	files := map[string][]byte{
		"root.crt":                 []byte(kindPKIPublicPEM(root)),
		"kyverno-admission.ca.crt": trustManagerPEM(admission),
		"kyverno-cleanup.ca.crt":   trustManagerPEM(cleanup),
	}
	read := func(name string) ([]byte, error) {
		if value, ok := files[name]; ok {
			return value, nil
		}
		return nil, os.ErrNotExist
	}
	verified, err := verifiedKyvernoPublicCAs(now, read)
	if err != nil || len(verified) != 2 {
		t.Fatalf("could not verify Kyverno intermediate CAs: %v", err)
	}
	admissionLeaf := cnpgTestLeaf(t, admission, admissionKey, now, 4)
	cleanupLeaf := cnpgTestLeaf(t, cleanup, cleanupKey, now, 5)
	for i, leaves := range [][2]*x509.Certificate{{admissionLeaf, cleanupLeaf}, {cleanupLeaf, admissionLeaf}} {
		ca := verified[i]
		if !bytes.Equal(ca.certificate, files[ca.authority+".ca.crt"]) {
			t.Fatalf("unexpected publication for %s", ca.authority)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca.certificate) {
			t.Fatal("could not load the pinned intermediate as a trust anchor")
		}
		options := x509.VerifyOptions{Roots: roots, CurrentTime: now}
		if _, err := leaves[0].Verify(options); err != nil {
			t.Fatalf("the intended leaf chain did not verify for %s: %v", ca.authority, err)
		}
		if _, err := leaves[1].Verify(options); err == nil {
			t.Fatalf("the sibling leaf was trusted by %s", ca.authority)
		}
	}

	shared := kindPKITestCA(t, "Iori Kind kyverno-cleanup CA", 6, 0, now, kindPKICATTL, admissionKey, root, rootKey)
	for _, candidate := range [][]byte{files["kyverno-admission.ca.crt"], trustManagerPEM(shared), []byte(kindPKIPublicPEM(cleanup)),
		[]byte(kindPKIPublicPEM(cleanup) + kindPKIPublicPEM(root)), nil} {
		files["kyverno-cleanup.ca.crt"] = candidate
		if result, err := verifiedKyvernoPublicCAs(now, read); result != nil || err == nil {
			t.Fatal("accepted a substituted or non-canonical Kyverno issuer")
		}
	}
}
