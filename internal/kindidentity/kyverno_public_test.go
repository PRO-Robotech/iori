// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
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
		"kyverno-admission.ca.crt": []byte(kindPKIPublicPEM(admission)),
		"kyverno-cleanup.ca.crt":   []byte(kindPKIPublicPEM(cleanup)),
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
	for _, candidate := range [][]byte{files["kyverno-admission.ca.crt"], []byte(kindPKIPublicPEM(shared)),
		[]byte(kindPKIPublicPEM(cleanup) + kindPKIPublicPEM(root)), nil} {
		files["kyverno-cleanup.ca.crt"] = candidate
		if result, err := verifiedKyvernoPublicCAs(now, read); result != nil || err == nil {
			t.Fatal("accepted a substituted or non-canonical Kyverno issuer")
		}
	}
}

func TestKyvernoPublicCAPublicationUsesCreateOnlyAndVerifiesReplay(t *testing.T) {
	cas := []kyvernoPublicCA{
		{authority: "kyverno-admission", secretName: "iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca", certificate: []byte("admission public CA")},
		{authority: "kyverno-cleanup", secretName: "kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca", certificate: []byte("cleanup public CA")},
	}
	for _, tc := range []struct {
		name      string
		status    int
		projected []byte
		wantError string
	}{
		{"first publish", http.StatusCreated, nil, ""},
		{"replay partial publish", http.StatusConflict, cas[0].certificate, ""},
		{"replay with substituted CA", http.StatusConflict, cas[1].certificate, "differs from the verified public issuer"},
		{"reject forbidden", http.StatusForbidden, nil, "HTTP 403"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var posted []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != kyvernoSecretCollection || r.URL.RawQuery != "" ||
					r.Header.Get("Authorization") != "Bearer fixture" || r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusForbidden)
					return
				}
				var sent cnpgPublicSecret
				if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
					t.Errorf("invalid publication payload: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				index := slices.IndexFunc(cas, func(ca kyvernoPublicCA) bool { return ca.secretName == sent.Metadata.Name })
				if index < 0 || sent.Metadata.Namespace != "prt-kyverno" || sent.Metadata.Labels["app.kubernetes.io/managed-by"] != "bao-kyverno-profile" ||
					sent.APIVersion != "v1" || sent.Kind != "Secret" || sent.Type != "Opaque" || !sent.Immutable || len(sent.Data) != 1 ||
					!bytes.Equal(sent.Data["tls.crt"], cas[index].certificate) {
					t.Error("unexpected publication object")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				posted = append(posted, sent.Metadata.Name)
				mu.Unlock()
				if index == 0 {
					w.WriteHeader(tc.status)
					return
				}
				w.WriteHeader(http.StatusCreated)
			}))
			defer server.Close()
			origin, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			api := kubernetesAPI{client: server.Client(), origin: *origin, token: "fixture"}
			var projected []string
			err = api.publishKyvernoCAs(t.Context(), cas, func(name string) ([]byte, error) {
				projected = append(projected, name)
				return tc.projected, nil
			})
			mu.Lock()
			defer mu.Unlock()
			wantPosted := []string{cas[0].secretName}
			if tc.wantError == "" {
				wantPosted = append(wantPosted, cas[1].secretName)
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected %s, got %v", tc.wantError, err)
			}
			if !slices.Equal(posted, wantPosted) {
				t.Fatalf("unexpected POST requests: %v", posted)
			}
			var wantProjection []string
			if tc.status == http.StatusConflict {
				wantProjection = []string{"kyverno-admission.ca.crt"}
			}
			if !slices.Equal(projected, wantProjection) {
				t.Fatalf("unexpected projection reads: %v", projected)
			}
		})
	}
}

func TestKyvernoPublicCAProjectionWaitsOnlyWithinTheDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ca := kyvernoPublicCA{authority: "kyverno-admission", certificate: []byte("public CA")}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		attempts := 0
		if err := awaitKyvernoPublicCA(ctx, ca, func(string) ([]byte, error) {
			attempts++
			if attempts == 1 {
				return nil, os.ErrNotExist
			}
			return ca.certificate, nil
		}); err != nil || attempts != 2 {
			t.Fatalf("did not wait for delayed public CA projection: %v", err)
		}
		if err := awaitKyvernoPublicCA(ctx, ca, func(string) ([]byte, error) { return nil, os.ErrNotExist }); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("missing public CA projection did not stop at the deadline: %v", err)
		}
	})
}
