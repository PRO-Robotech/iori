// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

type databaseDataTokenReviewFixture struct {
	identity dborderowner.OpenBaoDatabaseDataKubernetesIdentity
	bearer   string
}

func startDatabaseDataTokenReview(t *testing.T) (string, []byte, func(dborderowner.OpenBaoDatabaseDataKubernetesIdentity) string, *atomic.Int64) {
	t.Helper()
	now := time.Now()
	caKey, serverKey := kindPKITestKey(t), kindPKITestKey(t)
	root := kindPKITestCA(t, "Database TokenReview TLS fixture", 1, 0, now.Add(-time.Minute), time.Hour, caKey, nil, caKey)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "kubernetes.default.svc"},
		DNSNames: []string{"kubernetes.default.svc"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	var active atomic.Pointer[databaseDataTokenReviewFixture]
	var reviews atomic.Int64
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture := active.Load()
		if fixture == nil || r.Method != http.MethodPost || r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" ||
			r.Header.Get("Authorization") != "Bearer "+fixture.bearer {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var review struct {
			Spec struct {
				Token     string
				Audiences []string
			}
		}
		if json.NewDecoder(r.Body).Decode(&review) != nil || review.Spec.Token != fixture.bearer ||
			len(review.Spec.Audiences) != 1 || review.Spec.Audiences[0] != fixture.identity.Audience {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		reviews.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
			"status": map[string]any{"authenticated": true, "audiences": review.Spec.Audiences,
				"user": map[string]string{"username": "system:serviceaccount:prt-iori:iori-api", "uid": fixture.identity.ServiceAccountUID}},
		})
	}))
	api.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: serverKey}}}
	api.StartTLS()
	t.Cleanup(api.Close)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "kubernetes.default.svc:443" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		dialer := net.Dialer{Timeout: time.Second}
		upstream, err := dialer.DialContext(r.Context(), "tcp", api.Listener.Addr().String())
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		socket, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer socket.Close()
		_, _ = buffered.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		if buffered.Flush() != nil {
			return
		}
		go func() { _, _ = io.Copy(upstream, buffered) }()
		_, _ = io.Copy(socket, upstream)
	}))
	t.Cleanup(proxy.Close)
	enable := func(identity dborderowner.OpenBaoDatabaseDataKubernetesIdentity) string {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		actor := databaseDataProbeAuth().identity
		jwt := databaseOfferFixtureJWT(t, key, time.Now(), actor, identity.Audience, func(claims map[string]any) {
			native := claims["kubernetes.io"].(map[string]any)
			native["serviceaccount"].(map[string]string)["uid"] = identity.ServiceAccountUID
		})
		active.Store(&databaseDataTokenReviewFixture{bearer: jwt, identity: identity})
		return jwt
	}
	return proxy.URL, []byte(strings.TrimSpace(kindPKIPublicPEM(root))), enable, &reviews
}
