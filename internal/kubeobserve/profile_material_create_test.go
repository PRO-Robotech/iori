// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestEnsureDeliveryMaterialReadsBackExactlyOneNativeCreate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		post     int
		readback string
		want     error
	}{
		{"accepted", http.StatusCreated, "exact", nil},
		{"concurrent winner", http.StatusConflict, "exact", nil},
		{"lost response", 0, "exact", nil},
		{"no visible material", http.StatusServiceUnavailable, "missing", ErrUnavailable},
		{"foreign material after conflict", http.StatusConflict, "changed", ErrProfileIdentityMismatch},
		{"native denial", http.StatusForbidden, "", ErrUnavailable},
		{"redirect", http.StatusTemporaryRedirect, "", ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeliveryMaterialFixture(t)
			requests := append(f.identityReads(), f.materialRead("missing"), f.post(tc.post))
			if tc.readback != "" {
				requests = append(requests, f.materialRead(tc.readback))
			}
			if tc.want == nil {
				requests = append(requests, f.identityReads()...)
				// An ordinary retry reads the same material and sends no second POST.
				requests = append(requests, f.identityReads()...)
				requests = append(requests, f.materialRead("exact"))
				requests = append(requests, f.identityReads()...)
			}
			f.expect(requests)
			if err := f.ensure(t.Context()); !errors.Is(err, tc.want) {
				t.Fatalf("EnsureDeliveryMaterial = %v, want %v", err, tc.want)
			}
			calls := int32(1)
			if tc.want == nil {
				if err := f.ensure(t.Context()); err != nil {
					t.Fatal(err)
				}
				calls++
			}
			if got := f.credentials.Load(); got != calls {
				t.Fatalf("credential reads = %d, want %d", got, calls)
			}
		})
	}
}

func TestEnsureDeliveryMaterialRegistersOnlyItsAdmissionPost(t *testing.T) {
	token, actor := workloadUpdateCredential()
	f := newDeliveryMaterialFixtureWithCredential(t, token)
	const deploymentUID = "5109bf52-d02b-4af5-be60-bf6cefe901b6"
	var phase atomic.Int32
	var registrations int
	begin := func(ctx context.Context, got PreparedDeliveryMaterialCreate) (func(), error) {
		registrations++
		digest, digestErr := nativecreate.Digest(f.marshal(f.object()))
		file, fileErr := workloaddelivery.DecodeFileConfig(f.config)
		if digestErr != nil || fileErr != nil || ctx.Err() != nil ||
			got != (PreparedDeliveryMaterialCreate{Scope: file.Delivery.Scope, DeploymentUID: deploymentUID, Name: f.name,
				MaterialDigest: f.digest, ObjectDigest: digest, Actor: actor}) || !phase.CompareAndSwap(0, 1) {
			t.Fatalf("unexpected material registration: %+v", got)
		}
		return func() { phase.Store(2) }, nil
	}
	f.onCreate = func(r *http.Request) {
		if phase.Load() != 1 || r.UserAgent() != nativecreate.FieldManager {
			t.Error("the CREATE did not carry its outstanding admission registration")
		}
	}
	requests := append(f.identityReads(), f.materialRead("missing"), f.post(0), f.materialRead("exact"))
	requests = append(requests, f.identityReads()...)
	requests = append(requests, f.identityReads()...)
	requests = append(requests, f.materialRead("exact"))
	requests = append(requests, f.identityReads()...)
	f.expect(requests)
	for range 2 {
		if err := f.reader.EnsureDeliveryMaterialWithAdmission(t.Context(), f.identity, f.name, f.digest, f.config, f.ca, deploymentUID, begin); err != nil {
			t.Fatal(err)
		}
	}
	if registrations != 1 || phase.Load() != 2 {
		t.Fatalf("registration or release repeated on immutable readback: %d registrations, phase %d", registrations, phase.Load())
	}
}

func TestEnsureDeliveryMaterialRejectsForeignMaterialAndChangedIdentities(t *testing.T) {
	for _, mode := range []string{"foreign", "mutable", "binary data", "ambiguous 404", "replaced opening namespace", "replaced opening account",
		"replaced closing namespace", "replaced closing account"} {
		t.Run(mode, func(t *testing.T) {
			f := newDeliveryMaterialFixture(t)
			requests := f.identityReads()
			want := ErrProfileIdentityMismatch
			switch mode {
			case "foreign", "mutable", "binary data":
				requests = append(requests, f.materialRead(mode))
			case "ambiguous 404":
				requests = append(requests, f.materialRead(mode))
				want = ErrInvalidResponse
			case "replaced opening namespace":
				requests = requests[:1]
				requests[0] = f.replaced(requests[0])
			case "replaced opening account":
				requests = requests[:2]
				requests[1] = f.replaced(requests[1])
			case "replaced closing namespace":
				requests = append(requests, f.materialRead("missing"), f.post(http.StatusCreated), f.materialRead("exact"))
				requests = append(requests, f.replaced(f.identityReads()[0]))
			case "replaced closing account":
				requests = append(requests, f.materialRead("missing"), f.post(http.StatusCreated), f.materialRead("exact"))
				closing := f.identityReads()
				requests = append(requests, closing[0], f.replaced(closing[1]))
			}
			f.expect(requests)
			if err := f.ensure(t.Context()); !errors.Is(err, want) {
				t.Fatalf("EnsureDeliveryMaterial = %v, want %v", err, want)
			}
		})
	}
}

func TestEnsureDeliveryMaterialRejectsInvalidPreparationBeforeUsingCredential(t *testing.T) {
	f := newDeliveryMaterialFixture(t)
	for _, mode := range []string{"wrong name", "wrong digest", "different scope", "different account lifetime", "unapproved input path", "private trust bytes"} {
		t.Run(mode, func(t *testing.T) {
			name, digest, config, ca := f.name, f.digest, f.config, f.ca
			switch mode {
			case "wrong name":
				name = "delivery-foreign"
			case "wrong digest":
				digest = "sha256:" + strings.Repeat("e", 64)
			case "different scope":
				config = bytes.ReplaceAll(config, []byte(`"clusterId":"cluster"`), []byte(`"clusterId":"foreign"`))
			case "different account lifetime":
				config = bytes.ReplaceAll(config, []byte(f.identity.ServiceAccountUID), []byte(f.identity.NamespaceUID))
			case "unapproved input path":
				config = bytes.ReplaceAll(config, []byte(workloaddelivery.InputMount+"/token"), []byte("/other/token"))
			case "private trust bytes":
				ca = append(bytes.Clone(ca), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("synthetic")})...)
			}
			if !bytes.Equal(config, f.config) || !bytes.Equal(ca, f.ca) {
				name, digest = deliveryTestName(config, ca)
			}
			if err := f.reader.EnsureDeliveryMaterial(t.Context(), f.identity, name, digest, config, ca); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("invalid input returned %v", err)
			}
		})
	}
	if f.credentials.Load() != 0 {
		t.Fatal("invalid inputs reached the credential provider")
	}
}

func TestPreparedDeliveryMaterialSizeLimit(t *testing.T) {
	f := newDeliveryMaterialFixture(t)
	for _, size := range []int{maxDeliveryMaterialBytes, maxDeliveryMaterialBytes + 1} {
		ca := append(bytes.Clone(f.ca), bytes.Repeat([]byte{' '}, size-len(f.config)-len(f.ca))...)
		name, digest := deliveryTestName(f.config, ca)
		if _, valid := preparedDeliveryMaterialScope(f.identity, name, digest, f.config, ca); valid != (size == maxDeliveryMaterialBytes) {
			t.Fatalf("material with %d total bytes: valid = %t", size, valid)
		}
	}
}

type deliveryMaterialRequest struct {
	method, path string
	status       int
	body         []byte
}

type deliveryMaterialFixture struct {
	t            *testing.T
	reader       *ProfileIdentityReader
	identity     ProfileIdentityQuery
	config, ca   []byte
	name, digest string
	namespace    string
	credential   string
	onCreate     func(*http.Request)
	credentials  atomic.Int32
	mu           sync.Mutex
	requests     []deliveryMaterialRequest
}

func newDeliveryMaterialFixture(t *testing.T) *deliveryMaterialFixture {
	t.Helper()
	return newDeliveryMaterialFixtureWithCredential(t, "writer-fixture")
}

func newDeliveryMaterialFixtureWithCredential(t *testing.T, credential string) *deliveryMaterialFixture {
	t.Helper()
	identity := ProfileIdentityQuery{ClusterID: "cluster", AccountID: "acc0123456789abcdefg", ApplicationID: "iap-0123456789abcdefg",
		NamespaceUID: "5109bf52-d02b-4af5-be60-bf6cefe901b3", ServiceAccountUID: "5109bf52-d02b-4af5-be60-bf6cefe901b4"}
	f := &deliveryMaterialFixture{t: t, identity: identity, credential: credential, namespace: "/api/v1/namespaces/" + identity.AccountID}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(func() {
		server.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.requests) != 0 {
			t.Errorf("Kubernetes did not receive %d expected requests", len(f.requests))
		}
	})
	cert := server.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	f.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	f.config = f.marshal(workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{
			Version: 1, Scope: workloaddelivery.Scope{InstallationID: "installation", ClusterID: identity.ClusterID, AccountID: identity.AccountID,
				ProjectID: "prj0123456789abcdefg", ApplicationID: identity.ApplicationID, EnvironmentID: "ien-0123456789abcdefg", ComponentID: "worker",
				NamespaceUID: string(identity.NamespaceUID), ServiceAccountUID: string(identity.ServiceAccountUID), ProfileID: "profile",
				ProfileDigest: "sha256:" + strings.Repeat("a", 64), LaunchPlanDigest: "sha256:" + strings.Repeat("b", 64),
				VaultNamespace: "tenant", AssignmentGeneration: "1", Revision: "6"},
			KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test", SubjectTokenAudience: "urn:subject",
			VaultAudience: "urn:vault", Issuer: "https://kaname.test", SubjectID: "service_account:worker", KeyID: "client",
			Bindings: []workloaddelivery.Binding{},
		},
		PodUIDFile:    workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile: workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
		Protected:     &workloaddelivery.ProtectedOwner{Origin: "https://delivery.test", FederationTokenAudience: "https://kaname.test"},
	})
	f.name, f.digest = deliveryTestName(f.config, f.ca)
	var err error
	f.reader, err = NewProfileIdentityReader(ProfileIdentityConfig{ClusterID: identity.ClusterID, Origin: server.URL, RootCAs: roots,
		Timeout: 3 * time.Second, Credentials: func(context.Context) (string, error) {
			f.credentials.Add(1)
			return credential, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *deliveryMaterialFixture) ensure(ctx context.Context) error {
	return f.reader.EnsureDeliveryMaterial(ctx, f.identity, f.name, f.digest, f.config, f.ca)
}

func (f *deliveryMaterialFixture) expect(requests []deliveryMaterialRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = requests
}

func (f *deliveryMaterialFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		f.t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL)
		http.NotFound(w, r)
		return
	}
	expected := f.requests[0]
	f.requests = f.requests[1:]
	if r.Method != expected.method || r.URL.Path != expected.path || r.URL.RawQuery != "" ||
		r.Header.Get("Authorization") != "Bearer "+f.credential || r.Header.Get("Accept") != "application/json" ||
		r.Header.Get("Cache-Control") != "no-cache, no-store" {
		f.t.Errorf("Kubernetes request = %s %s, want %s %s with the writer credential", r.Method, r.URL, expected.method, expected.path)
	}
	if r.Method == http.MethodPost {
		if f.onCreate != nil {
			f.onCreate(r)
		}
		body, err := io.ReadAll(r.Body)
		var sent, want map[string]any
		if err != nil || r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(body, &sent) != nil ||
			json.Unmarshal(expected.body, &want) != nil || !reflect.DeepEqual(sent, want) {
			f.t.Error("sent a different ConfigMap than the immutable prepared material")
		}
		if expected.status == 0 {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Location", "/unexpected-redirect")
		w.WriteHeader(expected.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(expected.status)
	_, _ = w.Write(expected.body)
}

func (f *deliveryMaterialFixture) identityReads() []deliveryMaterialRequest {
	query := f.identity
	namespace := map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]string{
		"name": query.AccountID, "uid": string(query.NamespaceUID), "resourceVersion": "12"}, "status": map[string]string{"phase": "Active"}}
	account := map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]string{
		"name": query.ApplicationID, "namespace": query.AccountID, "uid": string(query.ServiceAccountUID), "resourceVersion": "14"}}
	ns := deliveryMaterialRequest{http.MethodGet, f.namespace, http.StatusOK, f.marshal(namespace)}
	sa := deliveryMaterialRequest{http.MethodGet, f.namespace + "/serviceaccounts/" + query.ApplicationID, http.StatusOK, f.marshal(account)}
	return []deliveryMaterialRequest{ns, sa, ns}
}

func (f *deliveryMaterialFixture) replaced(request deliveryMaterialRequest) deliveryMaterialRequest {
	request.body = bytes.ReplaceAll(request.body, []byte(f.identity.NamespaceUID), []byte("b109bf52-d02b-4af5-be60-bf6cefe901b3"))
	request.body = bytes.ReplaceAll(request.body, []byte(f.identity.ServiceAccountUID), []byte("b109bf52-d02b-4af5-be60-bf6cefe901b4"))
	return request
}

func (f *deliveryMaterialFixture) materialRead(mode string) deliveryMaterialRequest {
	path := f.namespace + "/configmaps/" + f.name
	if mode == "missing" || mode == "ambiguous 404" {
		name := f.name
		if mode == "ambiguous 404" {
			name = "other-config-map"
		}
		return deliveryMaterialRequest{http.MethodGet, path, http.StatusNotFound, f.marshal(map[string]any{
			"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": http.StatusNotFound,
			"details": map[string]string{"kind": "configmaps", "name": name},
		})}
	}
	object := f.object()
	metadata := object["metadata"].(map[string]string)
	metadata["uid"], metadata["resourceVersion"] = "5109bf52-d02b-4af5-be60-bf6cefe901b5", "16"
	switch mode {
	case "foreign", "changed":
		object["data"].(map[string]string)[workloaddelivery.OwnerCAFileName] += "\n"
	case "mutable":
		object["immutable"] = false
	case "binary data":
		object["binaryData"] = map[string]string{"extra.bin": "Zml4dHVyZQ=="}
	}
	return deliveryMaterialRequest{http.MethodGet, path, http.StatusOK, f.marshal(object)}
}

func (f *deliveryMaterialFixture) post(status int) deliveryMaterialRequest {
	return deliveryMaterialRequest{http.MethodPost, f.namespace + "/configmaps", status, f.marshal(f.object())}
}

func (f *deliveryMaterialFixture) object() map[string]any {
	return map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "immutable": true,
		"metadata": map[string]string{"name": f.name, "namespace": f.identity.AccountID},
		"data":     map[string]string{"delivery.json": string(f.config), "delivery-owner-ca.pem": string(f.ca)}}
}

func (f *deliveryMaterialFixture) marshal(value any) []byte {
	f.t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func deliveryTestName(config, ca []byte) (string, string) {
	digest := workloaddelivery.ProtectedMaterialDigest(config, ca)
	value := strings.TrimPrefix(digest, "sha256:")
	return "iori-delivery." + value[:32] + "." + value[32:], digest
}
