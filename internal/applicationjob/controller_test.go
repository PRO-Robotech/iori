// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationjob

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/applicationpublish"
)

const (
	fixtureSAUID  = "243d082c-feba-4474-bdb1-974456ad496e"
	fixtureJobUID = "cabd082c-feba-4474-bdb1-974456ad496e"
	fixtureToken  = "fixture.api.bearer"
	successStatus = `{"succeeded":1,"conditions":[{"type":"SuccessCriteriaMet","status":"True"},{"type":"Complete","status":"True"}],"startTime":"2026-12-16T19:00:00Z","completionTime":"2026-12-16T19:00:03Z"}`
)

func fixtureConfig() Config {
	return Config{
		Installation: applicationpublish.KindInstallationID, Registry: "bootstrap.example:5443", APIEndpoint: "10.244.0.1:6443",
		AdapterImage: "bootstrap.example:5443/iori/adapter@sha256:" + strings.Repeat("a", 64),
		ToolingImage: "bootstrap.example:5443/iori/tools@sha256:" + strings.Repeat("b", 64),
	}
}

func fixtureOrder() applicationpublish.Order {
	return applicationpublish.Order{
		AccountID: "acc0123456789abcdefg", ApplicationID: "iap-0123456789abcdefg", Subject: "user:usr0123456789abcdefg",
		Source: "bootstrap.example:5443/iori/imports/app@sha256:" + strings.Repeat("c", 64),
	}
}

func permitted(order applicationpublish.Order) applicationpublish.ReconcileRequest {
	return applicationpublish.ReconcileRequest{
		Order: order, Installation: applicationpublish.KindInstallationID,
		PermitUntil: time.Now().Add(applicationpublish.PermitLifetime - 100*time.Millisecond),
	}
}

type apiFixture struct {
	sync.Mutex
	account, job    nativeObject
	requests        []string
	accountCreates  int
	jobCreates      int
	status          json.RawMessage
	loseCreateReply bool
	replaceJobUID   bool
	override        func(nativeObject) nativeObject
}

func newFixture(t *testing.T, f *apiFixture) *Controller {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.Lock()
		defer f.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer "+fixtureToken || r.URL.RawQuery != "" {
			t.Error("unexpected Kubernetes request identity or query")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		group, kind, collection, uid, target := "", "serviceaccounts", accountsPath, fixtureSAUID, &f.account
		if strings.HasPrefix(r.URL.Path, jobsPath) {
			group, kind, collection, uid, target = "batch", "jobs", jobsPath, fixtureJobUID, &f.job
		}
		send := func(code int, value any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(value)
		}
		apiError := func(code int, reason, name string) {
			send(code, fields{"apiVersion": "v1", "kind": "Status", "status": "Failure", "code": code, "reason": reason,
				"details": fields{"name": name, "kind": kind, "group": group}})
		}
		switch r.Method {
		case http.MethodGet:
			name := strings.TrimPrefix(r.URL.Path, collection+"/")
			if name == r.URL.Path || strings.Contains(name, "/") {
				t.Error("controller issued an unexpected Kubernetes GET")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if target.Metadata.Name != name {
				apiError(http.StatusNotFound, "NotFound", name)
				return
			}
			out := cloneObject(t, *target)
			if f.override != nil {
				out = f.override(out)
			}
			send(http.StatusOK, out)
		case http.MethodPost:
			if r.URL.Path != collection || r.Header.Get("Content-Type") != "application/json" {
				t.Error("controller issued an unexpected Kubernetes POST")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var object nativeObject
			if err := json.NewDecoder(r.Body).Decode(&object); err != nil {
				t.Error("controller sent an invalid object")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if target.Metadata.Name != "" {
				apiError(http.StatusConflict, "AlreadyExists", object.Metadata.Name)
				return
			}
			object.Metadata.ResourceVersion, object.Metadata.UID = "1", uid
			if kind == "jobs" {
				f.jobCreates++
				object.Metadata.Generation = 1
				if err := json.Unmarshal(nativeJobSpec(object, uid), &object.Spec); err != nil {
					t.Error(err)
				}
				object.Status = f.status
				if len(object.Status) == 0 {
					object.Status = json.RawMessage(`{}`)
				}
			} else {
				f.accountCreates++
			}
			*target = object
			if kind == "jobs" && f.replaceJobUID {
				target.Metadata.UID = fixtureSAUID
			}
			if kind == "jobs" && f.loseCreateReply {
				send(http.StatusBadGateway, fields{"message": "private upstream failure"})
				return
			}
			send(http.StatusCreated, object)
		default:
			t.Error("controller used a non-read/create method")
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	api := &kubernetes{origin: server.URL, client: client, token: func() (string, error) { return fixtureToken, nil }}
	return &Controller{cfg: fixtureConfig(), api: api}
}

func cloneObject(t *testing.T, object nativeObject) nativeObject {
	t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	var result nativeObject
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestApplicationJobReconcilesExactWorkerAndThenOnlyReads(t *testing.T) {
	f := &apiFixture{loseCreateReply: true}
	c := newFixture(t, f)
	order := fixtureOrder()
	result, err := c.Reconcile(t.Context(), permitted(order))
	if err != nil || result != (applicationpublish.Result{State: "pending"}) {
		t.Fatalf("unexpected first result %v, %v", result, err)
	}
	f.Lock()
	saName := order.AccountID + "--" + order.ApplicationID
	name := f.job.Metadata.Name
	want := []string{"GET " + accountsPath + "/" + saName, "POST " + accountsPath, "GET " + accountsPath + "/" + saName,
		"GET " + jobsPath + "/" + name, "POST " + jobsPath, "GET " + jobsPath + "/" + name, "GET " + accountsPath + "/" + saName}
	if !slices.Equal(f.requests, want) || f.accountCreates != 1 || f.jobCreates != 1 || !strings.HasPrefix(name, "import-") || len(name) != 59 {
		t.Fatalf("unexpected reconciliation calls %v", f.requests)
	}
	f.requests = nil
	f.job.Status = json.RawMessage(successStatus)
	f.Unlock()
	image, _ := order.Image(c.cfg.Registry)
	order.Subject = "user:usr00000000000000003"
	result, err = c.Reconcile(t.Context(), applicationpublish.ReconcileRequest{Order: order, Installation: c.cfg.Installation})
	if err != nil || result != (applicationpublish.Result{State: "published", Image: image}) {
		t.Fatalf("unexpected readback %v, %v", result, err)
	}
	f.Lock()
	defer f.Unlock()
	if !slices.Equal(f.requests, []string{want[0], want[3], want[6]}) || f.accountCreates != 1 || f.jobCreates != 1 {
		t.Fatalf("retry issued unexpected calls %v", f.requests)
	}
	checkWorker(t, c.cfg, f.job, order)
}

func checkWorker(t *testing.T, cfg Config, job nativeObject, order applicationpublish.Order) {
	t.Helper()
	template := job.Spec["template"].(fields)
	labels := template["metadata"].(fields)["labels"].(fields)
	pod := template["spec"].(fields)
	main := pod["containers"].([]any)[0].(fields)
	init := pod["initContainers"].([]any)[0].(fields)
	args := []any{"publish-application", order.AccountID, order.ApplicationID, order.Source, cfg.Registry}
	if labels["app.kubernetes.io/name"] != "application-publisher-worker" || job.Metadata.Annotations[accountUIDKey] != fixtureSAUID ||
		pod["automountServiceAccountToken"] != false || pod["serviceAccountName"] != order.AccountID+"--"+order.ApplicationID ||
		pod["enableServiceLinks"] != false || pod["restartPolicy"] != "Never" || pod["imagePullSecrets"] != nil ||
		!slices.Equal(main["args"].([]any), args) || !slices.Equal(main["command"].([]any), []any{"/work/iori-adapter"}) ||
		!slices.Equal(init["args"].([]any), []any{"install-application-publisher"}) || init["image"] != cfg.AdapterImage || main["image"] != cfg.ToolingImage {
		t.Fatal("the worker was not confined to the approved Pod and invocation")
	}
	volumes := pod["volumes"].([]any)
	if len(volumes) != 6 {
		t.Fatal("unexpected worker volumes")
	}
	// Check the Kubernetes wire format independently of the worker builder.
	// Trust-manager publishes one ca.crt per Bundle in prt-oci-publish.
	var wantTrust []any
	if err := json.Unmarshal([]byte(`[
        {"name":"zot-ca","configMap":{"name":"trust-zot-server","defaultMode":292,
            "items":[{"key":"ca.crt","path":"ca.crt"}]}},
        {"name":"signer-trust","projected":{"defaultMode":292,"sources":[
            {"configMap":{"name":"trust-openbao-root","items":[{"key":"ca.crt","path":"root.crt"}]}},
            {"configMap":{"name":"trust-image-signing","items":[{"key":"ca.crt","path":"ca.crt"}]}}
        ]}}
    ]`), &wantTrust); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual([]any{volumes[1], volumes[3]}, wantTrust) {
		t.Fatal("worker must isolate Zot transport trust and both signing chain inputs")
	}
	token := volumes[4].(fields)["projected"].(fields)["sources"].([]any)[0].(fields)["serviceAccountToken"].(fields)
	signer := volumes[2].(fields)["secret"].(fields)
	if token["audience"] != "https://zot.prt-zot.svc.cluster.local:5000/publisher" || token["path"] != "token" ||
		token["expirationSeconds"] != float64(600) || signer["secretName"] != "tls-application-publisher" {
		t.Fatal("unexpected credential projection")
	}
}

func TestApplicationJobRejectsInvalidOrdersAndCollisions(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(nativeObject) nativeObject
	}{
		{"foreign ServiceAccount", func(o nativeObject) nativeObject {
			if o.Kind == "ServiceAccount" {
				o.Metadata.Labels[ownerLabel] = "foreign"
			}
			return o
		}},
		{"replaced ServiceAccount", func(o nativeObject) nativeObject {
			if o.Kind == "ServiceAccount" {
				o.Metadata.UID = fixtureJobUID
			}
			return o
		}},
		{"ServiceAccount with an imagePullSecret", func(o nativeObject) nativeObject {
			if o.Kind == "ServiceAccount" {
				o.PullSecrets = []json.RawMessage{[]byte(`{"name":"foreign"}`)}
			}
			return o
		}},
		{"Job owned elsewhere", func(o nativeObject) nativeObject {
			if o.Kind == "Job" {
				o.Metadata.OwnerReferences = []json.RawMessage{[]byte(`{"name":"foreign"}`)}
			}
			return o
		}},
		{"Job with another signing issuer", func(o nativeObject) nativeObject {
			if o.Kind == "Job" {
				pod := o.Spec["template"].(fields)["spec"].(fields)
				trust := pod["volumes"].([]any)[3].(fields)["projected"].(fields)
				trust["sources"].([]any)[1].(fields)["configMap"].(fields)["name"] = "trust-zot-server"
			}
			return o
		}},
		{"Job with an injected sidecar", func(o nativeObject) nativeObject {
			if o.Kind == "Job" {
				pod := o.Spec["template"].(fields)["spec"].(fields)
				pod["containers"] = append(pod["containers"].([]any), fields{"name": "foreign", "image": "foreign:latest"})
			}
			return o
		}},
		{"Job generation changed", func(o nativeObject) nativeObject {
			if o.Kind == "Job" {
				o.Metadata.Generation++
			}
			return o
		}},
		{"Job with conflicting terminal evidence", func(o nativeObject) nativeObject {
			if o.Kind == "Job" {
				o.Status = json.RawMessage(`{"succeeded":1,"conditions":[{"type":"Complete","status":"True"},{"type":"Failed","status":"True"}]}`)
			}
			return o
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := &apiFixture{}
			c := newFixture(t, f)
			order := fixtureOrder()
			invalid := order
			invalid.Source = strings.Replace(invalid.Source, "/iori/imports/", "/elsewhere/", 1)
			if _, err := c.Reconcile(t.Context(), permitted(invalid)); err == nil || len(f.requests) != 0 {
				t.Fatal("invalid order reached Kubernetes")
			}
			if _, err := c.Reconcile(t.Context(), permitted(order)); err != nil {
				t.Fatal(err)
			}
			f.Lock()
			f.override = test.edit
			f.requests = nil
			f.Unlock()
			if result, err := c.Reconcile(t.Context(), permitted(order)); err == nil || result != (applicationpublish.Result{}) {
				t.Fatalf("accepted untrusted result: %v, %v", result, err)
			}
			f.Lock()
			defer f.Unlock()
			for _, request := range f.requests {
				if !strings.HasPrefix(request, "GET ") {
					t.Fatalf("unexpected write on a collision: %s", request)
				}
			}
		})
	}
}

func TestApplicationJobRequiresCreateReadbackOfTheSameUID(t *testing.T) {
	f := &apiFixture{replaceJobUID: true}
	c := newFixture(t, f)
	if result, err := c.Reconcile(t.Context(), permitted(fixtureOrder())); err == nil || result != (applicationpublish.Result{}) {
		t.Fatalf("accepted an unconfirmed Job %v, %v", result, err)
	}
}

func TestApplicationJobDoesNotPostWithoutItsCurrentPermit(t *testing.T) {
	f := &apiFixture{}
	c := newFixture(t, f)
	request := permitted(fixtureOrder())
	expired := request
	expired.PermitUntil = time.Now().Add(-time.Second)
	wrongInstallation := request
	wrongInstallation.Installation = "foreign"
	for _, invalid := range []applicationpublish.ReconcileRequest{expired, wrongInstallation} {
		if _, err := c.Reconcile(t.Context(), invalid); err == nil || len(f.requests) != 0 {
			t.Fatalf("invalid permit reached Kubernetes: %v", err)
		}
	}
	request.PermitUntil = time.Time{}
	if result, err := c.Reconcile(t.Context(), request); err != nil || result.State != "missing" {
		t.Fatalf("read-only reconciliation of an absent worker: %v, %v", result, err)
	}
	client, err := c.api.session()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ensure(t.Context(), accountsPath, "serviceaccounts", "", serviceAccount("fixture"), expired.PermitUntil); err == nil {
		t.Fatal("last writer accepted an expired permit")
	}
	if f.accountCreates != 0 || f.jobCreates != 0 {
		t.Fatal("read-only or expired request created a worker")
	}
}

func TestApplicationJobConcurrentOrdersConvergeOnOneWorker(t *testing.T) {
	f := &apiFixture{}
	c := newFixture(t, f)
	order := fixtureOrder()
	var calls sync.WaitGroup
	for range 8 {
		calls.Go(func() {
			if result, err := c.Reconcile(t.Context(), permitted(order)); err != nil || result.State != "pending" {
				t.Errorf("concurrent reconciliation did not converge: %v, %v", result, err)
			}
		})
	}
	calls.Wait()
	f.Lock()
	defer f.Unlock()
	if f.accountCreates != 1 || f.jobCreates != 1 {
		t.Fatalf("created %d ServiceAccounts and %d Jobs", f.accountCreates, f.jobCreates)
	}
}

func TestApplicationJobRecognizesOnlyConsistentTerminalStatus(t *testing.T) {
	for _, tc := range []struct{ raw, state string }{
		{`{}`, "pending"},
		{`{"active":1}`, "pending"},
		{`{"terminating":1,"conditions":[{"type":"FailureTarget","status":"True"}]}`, "pending"},
		{`{"conditions":[{"type":"FailureTarget","status":"True"},{"type":"Failed","status":"True"}],"failed":1}`, "failed"},
		{successStatus, "published"},
		{`{"succeeded":1}`, "pending"},
		{"null", ""},
		{`{"succeeded":1,"conditions":[{"type":"Complete","status":"True"}]}`, ""},
		{`{"active":1,"conditions":[{"type":"Failed","status":"True"}]}`, ""},
		{`{"conditions":[{"type":"Failed","status":"False"}]}`, ""},
	} {
		result, err := readJobResult(json.RawMessage(tc.raw), "image")
		if result.State != tc.state || (err == nil) != (tc.state != "") || (result.Image != "") != (tc.state == "published") {
			t.Errorf("wrong result for %s: %v, %v", tc.raw, result, err)
		}
	}
}

func TestApplicationJobConfigRejectsUnpinnedInputs(t *testing.T) {
	if err := fixtureConfig().validate(); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*Config){
		func(c *Config) { c.Registry = "https://bootstrap.example:5443" },
		func(c *Config) { c.Registry = "bootstrap.example" },
		func(c *Config) { c.Registry = applicationpublish.Destination },
		func(c *Config) { c.APIEndpoint = "127.0.0.1:6443" },
		func(c *Config) { c.APIEndpoint = "10.244.0.1:443" },
		func(c *Config) { c.APIEndpoint = "10.244.0.1:06443" },
		func(c *Config) { c.APIEndpoint = "[::ffff:10.244.0.1]:6443" },
		func(c *Config) { c.APIEndpoint = "10.244.0.1:6443/other" },
		func(c *Config) { c.APIEndpoint = "192.0.2.31:6443" },
		func(c *Config) { c.APIEndpoint = "kubernetes.default.svc" },
		func(c *Config) { c.AdapterImage = "bootstrap.example:5443/adapter:latest" },
		func(c *Config) { c.ToolingImage = "bootstrap.example:5443/tooling:latest" },
	} {
		cfg := fixtureConfig()
		edit(&cfg)
		if cfg.validate() == nil {
			t.Error("accepted unsafe application publisher configuration")
		}
	}
}
