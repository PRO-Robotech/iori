// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func servingRequest(t *testing.T, k kindKubelet, mutate func(*x509.CertificateRequest)) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "system:node:" + k.name, Organization: []string{"system:nodes"}},
		DNSNames: []string{k.name}, IPAddresses: []net.IP{net.ParseIP(k.ip)},
	}
	if mutate != nil {
		mutate(template)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestKindKubeletServingIdentity(t *testing.T) {
	const origin = "https://172.18.0.3:6443"
	k := kindKubelet{name: "iori-test-control-plane", uid: "72cc1537-0779-42ba-ae8f-9a230b1ea9ef", ip: "172.18.0.3"}
	t.Setenv("IORI_KIND_KUBELET_NODE", k.name)
	t.Setenv("IORI_KIND_KUBELET_NODE_UID", k.uid)
	if run, err := LoadKindKubeletController(origin); err != nil || run == nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"http://172.18.0.3:6443", "https://localhost:6443", "https://172.18.0.3:10250", "https://172.18.0.3:6443/suffix", "https://127.0.0.1:6443"} {
		if run, err := LoadKindKubeletController(bad); err == nil || run != nil {
			t.Fatalf("accepted origin %s", bad)
		}
	}
	t.Setenv("IORI_KIND_KUBELET_NODE_UID", "")
	if run, err := LoadKindKubeletController(origin); err == nil || run != nil {
		t.Fatal("missing binding")
	}
	now := time.Now().UTC()
	c := kindServingCSR{APIVersion: "certificates.k8s.io/v1", Kind: "CertificateSigningRequest"}
	c.Metadata.Name = "csr-4wp27"
	c.Metadata.UID = "932edf47-bf42-4d7f-954c-12a78f63e4af"
	c.Metadata.ResourceVersion = "101"
	c.Metadata.CreationTimestamp = now
	c.Spec.Username = "system:node:" + k.name
	c.Spec.SignerName = kubeletSigner
	c.Spec.Groups = []string{"system:nodes", "system:authenticated"}
	c.Spec.Usages = []string{"digital signature", "server auth"}
	c.Spec.Request = servingRequest(t, k, nil)
	created := now.Add(-time.Minute)
	if !k.matchesCSR(c, created, now) {
		t.Fatal("rejected native kubelet serving CSR")
	}
	for name, mutate := range map[string]func(*x509.CertificateRequest){
		"different subject":  func(x *x509.CertificateRequest) { x.Subject.CommonName = "system:node:unknown" },
		"extra organization": func(x *x509.CertificateRequest) { x.Subject.Organization = append(x.Subject.Organization, "other") },
		"other node":         func(x *x509.CertificateRequest) { x.DNSNames = []string{"other-control-plane"} },
		"additional address": func(x *x509.CertificateRequest) { x.IPAddresses = append(x.IPAddresses, net.ParseIP("172.18.0.4")) },
		"missing address":    func(x *x509.CertificateRequest) { x.IPAddresses = nil },
		"additional name":    func(x *x509.CertificateRequest) { x.DNSNames = append(x.DNSNames, "second") },
		"email":              func(x *x509.CertificateRequest) { x.EmailAddresses = []string{"node@example.invalid"} },
		"uri":                func(x *x509.CertificateRequest) { x.URIs = []*url.URL{{Scheme: "spiffe", Host: "example.invalid"}} },
		"extra extension": func(x *x509.CertificateRequest) {
			x.ExtraExtensions = []pkix.Extension{{Id: []int{1, 2, 3}, Value: []byte{5, 0}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := c
			changed.Spec.Request = servingRequest(t, k, mutate)
			if k.matchesCSR(changed, created, now) {
				t.Fatal("accepted unexpected CSR")
			}
		})
	}
	for name, mutate := range map[string]func(*kindServingCSR){
		"client":        func(v *kindServingCSR) { v.Spec.SignerName = "kubernetes.io/kube-apiserver-client-kubelet" },
		"wrong caller":  func(v *kindServingCSR) { v.Spec.Username = "system:node:other-control-plane" },
		"wrong group":   func(v *kindServingCSR) { v.Spec.Groups = []string{"system:authenticated"} },
		"client usage":  func(v *kindServingCSR) { v.Spec.Usages = []string{"digital signature", "client auth"} },
		"lifetime":      func(v *kindServingCSR) { v.Spec.ExpirationSeconds = new(int32(86400)) },
		"predates node": func(v *kindServingCSR) { v.Metadata.CreationTimestamp = created.Add(-time.Second) },
		"deleting":      func(v *kindServingCSR) { v.Metadata.DeletionTimestamp = &now },
		"bad signature": func(v *kindServingCSR) {
			block, _ := pem.Decode(v.Spec.Request)
			block.Bytes[len(block.Bytes)-1] ^= 1
			v.Spec.Request = pem.EncodeToMemory(block)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := c
			mutate(&changed)
			if k.matchesCSR(changed, created, now) {
				t.Fatal("accepted changed identity")
			}
		})
	}
}

func TestKindKubeletApprovalReconcilesOnlyPinnedNode(t *testing.T) {
	k := kindKubelet{name: "iori-test-control-plane", uid: "72cc1537-0779-42ba-ae8f-9a230b1ea9ef", ip: "172.18.0.3"}
	const name, uid = "csr-jr2p9", "b104113a-e108-477d-8924-9f1b3717c63b"
	csr := servingRequest(t, k, nil)
	now := time.Now().UTC().Truncate(time.Second)
	for _, mode := range []string{"approve", "response lost", "write rejected", "read mismatch", "node replaced", "address changed", "port changed", "ambiguous", "wrong signer", "partial", "already denied", "conflict", "malformed request"} {
		t.Run(mode, func(t *testing.T) {
			writes := 0
			meta := map[string]any{"name": name, "uid": uid, "resourceVersion": "107", "creationTimestamp": now}
			spec := map[string]any{"signerName": kubeletSigner, "request": csr, "groups": []string{"system:nodes", "system:authenticated"},
				"username": "system:node:" + k.name, "usages": []string{"digital signature", "server auth"}}
			c := map[string]any{"kind": "CertificateSigningRequest", "apiVersion": "certificates.k8s.io/v1", "metadata": meta, "spec": spec}
			items := []any{c}
			listMeta := map[string]any{"resourceVersion": "109"}
			switch mode {
			case "wrong signer":
				spec["signerName"] = "example.invalid/test"
			case "malformed request":
				spec["request"] = []byte("bad")
			case "ambiguous":
				items = append(items, c)
			case "partial":
				listMeta["continue"] = "more"
			case "already denied":
				c["status"] = map[string]any{"conditions": []any{map[string]string{"type": "Denied", "status": "True"}}}
			}
			nodeUID, ip, port := k.uid, k.ip, 10250
			switch mode {
			case "node replaced":
				nodeUID = uid
			case "address changed":
				ip = "172.18.0.42"
			case "port changed":
				port = 10251
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer projected" {
					t.Error("projected token missing")
				}
				w.Header().Set("Content-Type", "application/json")
				enc := json.NewEncoder(w)
				switch r.Method + " " + r.URL.Path {
				case "GET " + kindCSRPath:
					if r.URL.Query().Get("fieldSelector") != "spec.signerName="+kubeletSigner || r.URL.Query().Get("limit") != "8" {
						t.Error("unfiltered list")
					}
					_ = enc.Encode(map[string]any{"kind": "CertificateSigningRequestList", "apiVersion": "certificates.k8s.io/v1", "metadata": listMeta, "items": items})
				case "GET " + kindCSRPath + "/" + name:
					if mode == "conflict" {
						meta["resourceVersion"] = "108"
					}
					_ = enc.Encode(c)
				case "GET /api/v1/nodes/" + k.name:
					_ = enc.Encode(map[string]any{"apiVersion": "v1", "kind": "Node", "metadata": map[string]any{
						"name": k.name, "uid": nodeUID, "resourceVersion": "121", "creationTimestamp": now.Add(-time.Hour),
						"labels": map[string]string{"node-role.kubernetes.io/control-plane": "", "kubernetes.io/hostname": k.name}},
						"status": map[string]any{"addresses": []any{map[string]string{"type": "InternalIP", "address": ip}, map[string]string{"type": "Hostname", "address": k.name}},
							"daemonEndpoints": map[string]any{"kubeletEndpoint": map[string]int{"Port": port}}}})
				case "PATCH " + kindCSRPath + "/" + name + "/approval":
					writes++
					var payload map[string]any
					if r.Header.Get("Content-Type") != "application/merge-patch+json" || json.NewDecoder(r.Body).Decode(&payload) != nil ||
						len(payload) != 2 || !reflect.DeepEqual(payload["metadata"], map[string]any{"uid": uid, "resourceVersion": "107"}) || payload["status"] == nil {
						t.Error("expected only conditional approval")
					}
					if mode == "write rejected" {
						w.WriteHeader(409)
						return
					}
					meta["resourceVersion"] = "110"
					c["status"] = payload["status"]
					if mode == "read mismatch" {
						meta["uid"] = k.uid
					}
					if mode == "response lost" {
						w.WriteHeader(503)
						return
					}
					_ = enc.Encode(c)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			api := &kubernetesAPI{client: srv.Client(), origin: *u, projectedToken: func() (string, error) { return "projected", nil }}
			check := func(ctx context.Context) error { return k.reconcile(ctx, api) }
			err = check(t.Context())
			if mode == "approve" || mode == "response lost" {
				if err != nil || check(t.Context()) != nil || writes != 1 {
					t.Fatalf("approval=%v writes=%d", err, writes)
				}
				return
			}
			if mode == "already denied" || mode == "wrong signer" {
				if err != nil || writes != 0 {
					t.Fatalf("unrelated request touched: %v", err)
				}
				return
			}
			expected := 0
			if mode == "write rejected" || mode == "read mismatch" {
				expected = 1
			}
			if !errors.Is(err, errKindServingIdentity) || writes != expected || strings.Contains(err.Error(), "projected") {
				t.Fatalf("unexpected reconciliation %v writes=%d", err, writes)
			}
		})
	}
}
