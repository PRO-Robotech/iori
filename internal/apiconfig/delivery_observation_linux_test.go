// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestDeliveryObservationThroughCentralAPI(t *testing.T) {
	scope := workloadFactFixture().Scope
	const account = "acc0123456789abcdefg"
	const app = "iap-00000000000000001"
	ca, key := deliveryMatchTrust(t)
	material := newDeliveryMatchFixture(ca, key)
	material.useProtected()
	p := &material.plan
	p.Scope.Address.AccountID = account
	p.ClusterID, p.Target.TargetID = scope.Cluster, scope.Target
	authority := material.authority
	authority.ClusterID = scope.Cluster
	authority.Subjects = map[string]string{account + "/" + app: "service_account:worker"}
	config := &material.config.Delivery
	config.Scope.InstallationID, config.Scope.ClusterID, config.Scope.AccountID = scope.Installation, scope.Cluster, account
	for i, b := range config.Bindings {
		path := strings.Replace(b.Path, "account-a", account, 1)
		config.Bindings[i].Path = path
		p.Render[i] = effectreadback.NewWorkloadRenderBinding(p.Bindings[i].Slot, path, 1, b.Key, b.FileName)
	}
	material.seal(t)
	const ns = "/api/v1/namespaces/" + account
	var requests atomic.Int32
	var changed, substituted, mutable, offline atomic.Bool
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture-token" || offline.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.RequestURI {
		case ns:
			fmt.Fprintf(w, `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":%q,"uid":%q,"resourceVersion":"1"},"status":{"phase":"Active"}}`, account, p.NamespaceUID)
		case ns + "/serviceaccounts/" + app:
			uid := p.ServiceAccountUID
			if substituted.Load() {
				uid = "replacement"
			}
			fmt.Fprintf(w, `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":%q,"namespace":%q,"uid":%q,"resourceVersion":"9"}}`, app, account, uid)
		case ns + "/configmaps/material":
			data := string(material.material.Config)
			if changed.Load() {
				data += "\n"
			}
			fmt.Fprintf(w, `{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"material","namespace":%q,"uid":"cm-1","resourceVersion":"19"},"immutable":%t,"data":{"delivery.json":%q,"delivery-owner-ca.pem":%q}}`, account, !mutable.Load(), data, material.material.OwnerCA)
		default:
			t.Errorf("unexpected Kubernetes read %s", r.RequestURI)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer kube.Close()
	roots := x509.NewCertPool()
	roots.AddCert(kube.Certificate())
	k, err := kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{
		ClusterID: scope.Cluster, Origin: kube.URL, RootCAs: roots, Timeout: 3 * time.Second,
		Credentials: func(context.Context) (string, error) { return "fixture-token", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, dir)
	serverTLS := effectTestCertificate(t, dir, caFile, caKey, "central", cnpgKindWriterFenceServer, x509.ExtKeyUsageServerAuth, 4401, cnpgKindWriterFenceHost)
	server, err := ownerListener(ControllerListener{Address: cnpgKindWriterFenceAddress, CertificateFile: serverTLS.CertificateFile,
		KeyFile: serverTLS.KeyFile, ClientCAFile: caFile}, "delivery observations", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	socket := effectTestListener(t)
	cfg := Config{VaultProjectionAuthority: &VaultProjectionAuthorityConfig{}, WorkloadObservations: &workloadObservationSettings{}}
	enroll := func(name, uri string, serial int64) ReadOwner {
		pair := effectTestCertificate(t, dir, caFile, caKey, name, uri, x509.ExtKeyUsageClientAuth, serial)
		loaded, err := pair.Load()
		if err != nil {
			t.Fatal(err)
		}
		pin := sha256.Sum256(loaded.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
		grant := deliveryReader{Caller: uri, SPKI: hex.EncodeToString(pin[:]), Target: scope.Target, Account: account,
			Application: app, NamespaceUID: p.NamespaceUID, ServiceAccountUID: p.ServiceAccountUID}
		if uri != deliveryProfileCaller {
			grant.ConfigMaps = []string{"material"}
		}
		cfg.WorkloadObservations.MaterialReaders = append(cfg.WorkloadObservations.MaterialReaders, grant)
		return ReadOwner{Origin: "https://" + socket.Addr().String(), PeerURI: cnpgKindWriterFenceServer, TLS: pair}
	}
	planOwner := enroll("plan", deliveryPlanCaller, 4402)
	profileOwner := enroll("profile", deliveryProfileCaller, 4403)
	readers, err := cfg.deliveryReaderGrants(scope)
	if err != nil {
		t.Fatal(err)
	}
	ctrl := infrastructureReconciler{readers: readers, workloads: &workloadFactReconciler{scope: scope, identity: k}}
	callback := startInfrastructureAPI(t, ctrl.reconcile)
	live, cancel := context.WithCancel(t.Context())
	defer cancel()
	server.Handler = &workloadObservationAPI{lifetime: live, scope: scope, tasks: callback, readers: readers, slots: make(chan struct{}, 8)}
	effectTestServe(t, server, socket)
	authority.MaterialAuthority = &planOwner
	check, err := authority.loadCentralVerifier(scope.Installation, scope.Target, deliveryPlanCaller, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := openDeliveryIdentityVerification(profileOwner, 3*time.Second, scope.Installation, scope.Cluster, scope.Target, deliveryProfileCaller)
	if err != nil {
		t.Fatal(err)
	}
	q := kubeobserve.ProfileIdentityQuery{ClusterID: scope.Cluster, AccountID: account, ApplicationID: app,
		NamespaceUID: kubeobserve.UID(p.NamespaceUID), ServiceAccountUID: kubeobserve.UID(p.ServiceAccountUID)}
	if requests.Load() != 0 {
		t.Fatal("consumer queried infrastructure during startup")
	}
	if err = identity.Check(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name               string
		flag               *atomic.Bool
		match, unavailable bool
	}{
		{"approved", nil, true, false}, {"different delivery bytes", &changed, false, false}, {"recreated ServiceAccount", &substituted, false, false},
		{"mutable ConfigMap", &mutable, false, false}, {"API failure", &offline, false, true}, {"recovery", nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.flag != nil {
				tc.flag.Store(true)
				defer tc.flag.Store(false)
			}
			got, err := check(t.Context(), p)
			if got != tc.match || (err != nil) != tc.unavailable {
				t.Fatalf("match=%t error=%v reads=%d", got, err, requests.Load())
			}
		})
	}
	before := requests.Load()
	other := *p
	d := *p.DirectDelivery
	d.ConfigMap = "unregistered"
	other.DirectDelivery = &d
	if ok, err := check(t.Context(), &other); ok || err == nil {
		t.Fatal("unregistered ConfigMap accepted")
	}
	badOwner := planOwner
	badOwner.TLS = effectTestCertificate(t, dir, caFile, caKey, "reissued", deliveryPlanCaller, x509.ExtKeyUsageClientAuth, 4404)
	authority.MaterialAuthority = &badOwner
	bad, err := authority.loadCentralVerifier(scope.Installation, scope.Target, deliveryPlanCaller, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := bad(t.Context(), p); ok || err == nil {
		t.Fatal("same URI with unregistered key accepted")
	}
	if requests.Load() != before {
		t.Fatal("denied request reached Kubernetes")
	}
	cancel()
	if ok, err := check(t.Context(), p); ok || !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("retained approval after controller shutdown: %v %v", ok, err)
	}
	if requests.Load() != before {
		t.Fatal("unexpected fallback to Kubernetes")
	}
}

func TestDeliveryObservationBoundToRequestAndRole(t *testing.T) {
	scope := workloadFactFixture().Scope
	var pin [sha256.Size]byte
	pin[0] = 9
	q := deliveryObservationRequest{Installation: scope.Installation, Cluster: scope.Cluster, Target: scope.Target, Caller: deliveryPlanCaller,
		Nonce: workloadFactFixture().Nonce, ExpiresAt: time.Now().Add(2 * time.Second).UTC(), Expected: pin,
		Account: "acc0123456789abcdefg", Application: "iap-00000000000000001", NamespaceUID: "namespace", ServiceAccountUID: "service",
		MaterialDigest: matchFixturePin([]byte("material"))}
	q.ConfigMap = workloaddelivery.MaterialConfigMapName(q.MaterialDigest)
	cfg := Config{VaultProjectionAuthority: &VaultProjectionAuthorityConfig{}, WorkloadObservations: &workloadObservationSettings{MaterialReaders: []deliveryReader{{
		Caller: q.Caller, SPKI: hex.EncodeToString(pin[:]), Target: q.Target, Account: q.Account, Application: q.Application, NamespaceUID: q.NamespaceUID, ServiceAccountUID: q.ServiceAccountUID,
	}}}}
	readers, err := cfg.deliveryReaderGrants(scope)
	if err != nil {
		t.Fatal(err)
	}
	task := deliveryObservationTask{Request: q, Pin: pin}
	yes := true
	result := deliveryObservationResult{RequestSHA256: q.digest(), Matched: &yes}
	if !readers.allows(scope, task) || !result.valid(q) {
		t.Fatal("valid observation denied")
	}
	for name, edit := range map[string]func(*deliveryObservationRequest){
		"other installation": func(r *deliveryObservationRequest) { r.Installation = "elsewhere" },
		"different target":   func(r *deliveryObservationRequest) { r.Target = "other" },
		"service account":    func(r *deliveryObservationRequest) { r.ServiceAccountUID = "swapped" },
		"role":               func(r *deliveryObservationRequest) { r.Caller = deliveryProfileCaller },
		"other key":          func(r *deliveryObservationRequest) { r.Application = "iap-00000000000000002" },
		"wrong object":       func(r *deliveryObservationRequest) { r.ConfigMap = "wrong" },
		"expired":            func(r *deliveryObservationRequest) { r.ExpiresAt = time.Now().Add(-time.Second) },
		"empty hash":         func(r *deliveryObservationRequest) { r.Expected = [sha256.Size]byte{} },
	} {
		altered := task
		edit(&altered.Request)
		if readers.allows(scope, altered) || result.valid(altered.Request) {
			t.Errorf("accepted %s", name)
		}
	}
	swapped := q
	swapped.Nonce = "2cca19c8-a048-46f4-b3d4-09cd97903e59"
	if result.valid(swapped) {
		t.Fatal("accepted replay")
	}
	raw, _ := json.Marshal(infrastructureRequest{Operation: controlWorkload, Delivery: &task, Workload: &workloadFactRequest{}})
	if _, err := (&infrastructureReconciler{}).reconcile(t.Context(), raw, nil); err == nil {
		t.Fatal("accepted mixed controller operation")
	}
	if _, err := openDeliveryObservation(ReadOwner{}, time.Second, scope.Installation, scope.Cluster, scope.Target, apiruntime.WorkloadObservationCaller); err == nil {
		t.Fatal("accepted proxy as external reader")
	}
}
