//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestAssignmentDatabaseOrderReadsCurrentCNPGItem(t *testing.T) {
	fixture := newAssignmentDatabaseOwnerFixture(t)
	const (
		webhook       = "create.iori.example"
		serverUID     = "00000000-0000-4000-8000-000000000031"
		readerUID     = "00000000-0000-4000-8000-000000000032"
		qualifierUID  = "00000000-0000-4000-8000-000000000033"
		objectUID     = "00000000-0000-4000-8000-000000000034"
		replacedUID   = "00000000-0000-4000-8000-000000000035"
		readerName    = "system:serviceaccount:prt-cnpg:item-reader"
		qualifierName = "system:serviceaccount:prt-cnpg:qualifier"
		bearer        = "projected-reader-bearer"
		reviewPath    = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
	)
	cnpg := &fixture.session.Runtime.Owner.CNPG
	namespace := cnpg.Writer.Namespace
	target := dbordereffect.CreateTarget{NamespaceTarget: namespace, Kind: "Cluster", Resource: "clusters", Name: "database"}
	query := dbordereffect.CNPGCreateItemQuery{Target: target, UID: objectUID}
	namespacePath := "/api/v1/namespaces/" + namespace.Namespace
	itemPath := "/apis/postgresql.cnpg.io/v1/namespaces/" + namespace.Namespace + "/clusters/" + target.Name
	item := func(uid string) []byte {
		return fmt.Appendf(nil, `{"apiVersion":"postgresql.cnpg.io/v1","kind":"Cluster",
			"metadata":{"namespace":%q,"name":%q,"uid":%q,"resourceVersion":"17"},"spec":{"instances":1}}`,
			namespace.Namespace, target.Name, uid)
	}

	var mu sync.Mutex
	var scenario string
	var paths []string
	var namespaces int
	started, canceled := make(chan struct{}), make(chan struct{})
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		fault := scenario
		path := req.URL.Path
		paths = append(paths, path)
		if path == namespacePath {
			namespaces++
		}
		namespaceRead := namespaces
		mu.Unlock()
		if req.URL.RequestURI() != path || req.Header.Get("Authorization") != "Bearer "+bearer ||
			req.Header.Get("Accept") != "application/json" || req.Header.Get("Cache-Control") != "no-store" {
			t.Error("Kubernetes read did not use the exact native route and enrolled read credential")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case req.Method == http.MethodPost && path == reviewPath:
			var body struct{ APIVersion, Kind string }
			if json.NewDecoder(req.Body).Decode(&body) != nil || body.APIVersion != "authentication.k8s.io/v1" ||
				body.Kind != "SelfSubjectReview" {
				t.Error("reader did not authenticate through Kubernetes SelfSubjectReview")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			uid := readerUID
			if fault == "wrong reader UID" {
				uid = replacedUID
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview",
				"status":{"userInfo":{"username":%q,"uid":%q}}}`, readerName, uid)
		case req.Method == http.MethodGet && path == namespacePath:
			uid := namespace.NamespaceUID
			if fault == "replaced namespace after item read" && namespaceRead == 2 {
				uid = replacedUID
			}
			_, _ = fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":%q,"uid":%q,"resourceVersion":"8"},
				"status":{"phase":"Active"}}`, namespace.Namespace, uid)
		case req.Method == http.MethodGet && path == itemPath:
			switch fault {
			case "withdraw during item read":
				close(started)
				<-req.Context().Done()
				close(canceled)
			case "redirect":
				http.Redirect(w, req, "/unexpected", http.StatusTemporaryRedirect)
			case "replaced item":
				_, _ = w.Write(item(replacedUID))
			default:
				_, _ = w.Write(item(objectUID))
			}
		default:
			t.Errorf("unexpected Kubernetes request %s %s", req.Method, path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(api.Close)

	files := newDatabaseReferenceTestAuthority(t)
	caFile := writeFile(t, files.dir, "kube.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600)
	kube := &fixture.workload.embedded.effect.Kubernetes
	kube.Origin, kube.CAFile = api.URL, caFile
	cnpg.Writer.Origin, cnpg.Writer.CAFile = kube.Origin, kube.CAFile
	cnpg.Writer.ServerSPKISHA256 = sha256.Sum256(api.Certificate().RawSubjectPublicKeyInfo)
	cnpg.Observer.Namespace, cnpg.Observer.Writer, cnpg.Observer.WebhookName = namespace, cnpg.Writer.Writer, webhook
	guardKey, _ := databaseOrderGuardKey(t)
	fixture.session.Runtime.GuardConfigFile = writeFile(t, files.dir, "guard.json", fmt.Appendf(nil, `{
		"version":1,"apiServerUid":%q,"validatingWebhookConfiguration":"iori-cnpg-create","timeout":"2s",
		"endpoint":{"url":"https://admission.example/validate-cnpg-create","caBundleSha256":"%x"},
		"qualifier":{"username":%q,"uid":%q},"vwcReadTokenFile":%q,"leaseFile":%q,"leasePublicKey":%q
	}`, serverUID, sha256.Sum256([]byte("webhook CA")), qualifierName, qualifierUID, filepath.Join(files.dir, "vwc-token"),
		filepath.Join(files.dir, "lease.json"), base64.RawURLEncoding.EncodeToString(guardKey)), 0600)
	cutKey, _ := databaseOrderGuardKey(t)
	profile := assignmentDatabaseOrderAudit{
		Owner:     ReadOwner{Origin: "https://audit.example", PeerURI: files.peerURI, TLS: files.client},
		AuditFile: filepath.Join(files.dir, "native-audit.jsonl"), CutPublicKey: base64.RawURLEncoding.EncodeToString(cutKey),
		ItemReader: &assignmentDatabaseOrderItemReader{Username: readerName, UID: readerUID,
			TokenFile: writeFile(t, files.dir, "kube-reader.token", []byte(bearer), 0600)},
	}
	original := *profile.ItemReader
	open := func() (*assignmentDatabaseOrderAuditReader, error) {
		return profile.open(2*time.Second, &controllerEndpointClaims{origins: map[string]bool{api.URL: true}, identities: make(map[string]bool)})
	}
	profile.ItemReader.TokenFile = profile.AuditFile
	if _, err := open(); err == nil {
		t.Fatal("the read credential reused the native audit file")
	}
	*profile.ItemReader = original
	lifetime, withdraw := context.WithCancel(t.Context())
	defer withdraw()
	for _, actor := range []dbordereffect.WriterIdentity{cnpg.Writer.Writer, {Username: readerName, UID: qualifierUID}} {
		profile.ItemReader.Username, profile.ItemReader.UID = actor.Username, actor.UID
		var err error
		fixture.workload.databaseOrderAudit, err = open()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.workload.databaseOrderOwnerRuntime(lifetime, fixture.cfg, fixture.scope, fixture.session); !errors.Is(err, dborderowner.ErrInvalid) {
			t.Fatalf("the reader reused an existing CNPG authority: %v", err)
		}
	}
	*profile.ItemReader = original
	var err error
	fixture.workload.databaseOrderAudit, err = open()
	if err != nil {
		t.Fatal(err)
	}
	bind := func() dbordereffect.ReadCNPGCreateItem {
		t.Helper()
		runtime, err := fixture.workload.databaseOrderOwnerRuntime(lifetime, fixture.cfg, fixture.scope, fixture.session)
		if err != nil {
			t.Fatal(err)
		}
		observer := runtime.Owner.CNPG.Observer
		if observer.ReadItem == nil || observer.ReadAudit == nil || observer.VerifyNamespace == nil || cnpg.Observer.ReadItem != nil {
			t.Fatal("assignment did not join distinct audit and item readback to the scoped native observer")
		}
		return observer.ReadItem
	}
	read := bind()
	check := func(t *testing.T, asked dbordereffect.CNPGCreateItemQuery, want error, wantedPaths ...string) {
		t.Helper()
		start := time.Now()
		got, err := read(t.Context(), asked)
		if !errors.Is(err, want) {
			t.Fatalf("read error %v, want %v", err, want)
		}
		if err == nil {
			if got.Target != asked.Target || !bytes.Equal(got.Object, item(objectUID)) ||
				got.MeasuredAt.Before(start) || got.MeasuredAt.After(time.Now()) {
				t.Fatal("current item read did not preserve the exact native response and read time")
			}
		} else if got.Target != (dbordereffect.CreateTarget{}) || len(got.Object) != 0 || !got.MeasuredAt.IsZero() {
			t.Fatal("an unconfirmed item produced native evidence")
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(paths, wantedPaths) {
			t.Fatalf("native reads %v, want %v", paths, wantedPaths)
		}
		paths, namespaces = nil, 0
	}
	check(t, query, nil, reviewPath, namespacePath, itemPath, namespacePath)
	foreign := query
	foreign.Target.Scope.Address.EnvironmentID = "ien-00000000000000002"
	check(t, foreign, dborderowner.ErrDenied)
	foreign = query
	foreign.Target.Resource = "secrets"
	check(t, foreign, dborderowner.ErrDenied)
	for _, tc := range []struct {
		name  string
		paths []string
	}{
		{"wrong reader UID", []string{reviewPath}},
		{"replaced item", []string{reviewPath, namespacePath, itemPath}},
		{"redirect", []string{reviewPath, namespacePath, itemPath}},
		{"replaced namespace after item read", []string{reviewPath, namespacePath, itemPath, namespacePath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			scenario = tc.name
			mu.Unlock()
			check(t, query, dborderowner.ErrUnavailable, tc.paths...)
		})
	}
	cnpg.Writer.ServerSPKISHA256[0] ^= 1
	read = bind()
	check(t, query, dborderowner.ErrUnavailable)
	cnpg.Writer.ServerSPKISHA256[0] ^= 1
	read = bind()

	mu.Lock()
	scenario = "withdraw during item read"
	mu.Unlock()
	result := make(chan error, 1)
	go func() {
		got, err := read(t.Context(), query)
		if len(got.Object) != 0 {
			err = errors.New("withdrawn session returned a current item")
		}
		result <- err
	}()
	waitCtx, endWait := context.WithTimeout(t.Context(), 3*time.Second)
	defer endWait()
	waitDatabaseOrderRuntime(t, waitCtx, started)
	withdraw()
	waitDatabaseOrderRuntime(t, waitCtx, canceled)
	select {
	case err := <-result:
		if !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("withdrawn read error %v", err)
		}
	case <-waitCtx.Done():
		t.Fatal("withdrawn read remained in flight")
	}
	mu.Lock()
	paths, namespaces = nil, 0
	mu.Unlock()
	check(t, query, dborderowner.ErrUnavailable)
}
