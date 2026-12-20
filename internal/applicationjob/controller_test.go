// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationjob

import (
	"context"
	"encoding/json"
	"errors"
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

func fixtureClaim(order applicationpublish.Order) applicationpublish.Claim {
	return applicationpublish.Claim{
		Order: order, Installation: applicationpublish.KindInstallationID, State: "pending",
		Until: time.Now().Add(20 * time.Second), ID: "fixture",
	}
}

type queueFixture struct {
	permits, cleanupPermits int
	denyAfter               int
	reports                 []applicationpublish.Progress
	finishErr               error
}

func (*queueFixture) Claim(context.Context) ([]applicationpublish.Claim, error) { return nil, nil }

func (q *queueFixture) CreatePermit(context.Context, applicationpublish.Claim) (time.Time, error) {
	q.permits++
	if q.denyAfter > 0 && q.permits >= q.denyAfter {
		return time.Time{}, nil
	}
	return time.Now().Add(time.Second), nil
}

func (q *queueFixture) CleanupPermit(context.Context, applicationpublish.Claim) (time.Time, error) {
	q.cleanupPermits++
	return time.Now().Add(time.Second), nil
}

func (q *queueFixture) Finish(_ context.Context, _ applicationpublish.Claim, progress applicationpublish.Progress) error {
	q.reports = append(q.reports, progress)
	return q.finishErr
}

type apiFixture struct {
	sync.Mutex
	account, job    nativeObject
	requests        []string
	accountCreates  int
	jobCreates      int
	deletes         []string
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
		case http.MethodDelete:
			var opts struct {
				PropagationPolicy string `json:"propagationPolicy"`
				Preconditions     struct {
					UID, ResourceVersion string
				}
			}
			if err := json.NewDecoder(r.Body).Decode(&opts); err != nil || r.URL.Path != collection+"/"+target.Metadata.Name ||
				opts.Preconditions.UID != target.Metadata.UID || opts.Preconditions.ResourceVersion != target.Metadata.ResourceVersion ||
				opts.PropagationPolicy != "Foreground" || target.Metadata.UID == "" {
				t.Error("unfenced deletion")
				w.WriteHeader(http.StatusConflict)
				return
			}
			if kind == "serviceaccounts" && f.job.Metadata.UID != "" {
				t.Error("deleted the account before confirming the Job was gone")
			}
			f.deletes = append(f.deletes, kind)
			*target = nativeObject{}
			send(http.StatusOK, fields{"apiVersion": "v1", "kind": "Status", "status": "Success"})
		default:
			t.Error("controller used an unexpected method")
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

func TestApplicationJobReconcilesExactWorkerAndCleansUpAfterDurableOutcome(t *testing.T) {
	f := &apiFixture{loseCreateReply: true}
	c := newFixture(t, f)
	order := fixtureOrder()
	item := fixtureClaim(order)
	q := &queueFixture{}
	if err := c.reconcile(t.Context(), q, item); err != nil {
		t.Fatal(err)
	}
	name := f.job.Metadata.Name
	if q.permits != 2 || !slices.Equal(q.reports, []applicationpublish.Progress{
		{State: "running", AccountUID: fixtureSAUID, JobUID: fixtureJobUID},
	}) || f.accountCreates != 1 || f.jobCreates != 1 || !strings.HasPrefix(name, "import-") || len(name) != 59 {
		t.Fatalf("creation did not use two distinct authorizations and bind one observed worker: %v", f.requests)
	}
	checkWorker(t, c.cfg, f.job, order)
	f.job.Status = json.RawMessage(successStatus)
	item.State, item.AccountUID, item.JobUID = "running", fixtureSAUID, fixtureJobUID
	q.finishErr = errors.New("lost terminal WAL confirmation")
	if err := c.reconcile(t.Context(), q, item); err == nil || len(f.deletes) != 0 {
		t.Fatal("cleanup preceded a WAL-confirmed outcome")
	}
	for range 2 {
		// Recreating the controller is sufficient after loss of the outcome
		// response. Neither application Job nor SA is created again.
		c = &Controller{cfg: c.cfg, api: c.api}
		q.finishErr = nil
		if err := c.reconcile(t.Context(), q, item); err != nil {
			t.Fatal(err)
		}
	}
	if got := q.reports[len(q.reports)-1]; got != (applicationpublish.Progress{State: "published", AccountUID: fixtureSAUID, JobUID: fixtureJobUID}) {
		t.Fatalf("unexpected durable outcome %v", got)
	}
	item.State = "published"
	for range 3 {
		if err := c.reconcile(t.Context(), q, item); err != nil {
			t.Fatal(err)
		}
	}
	if q.permits != 2 || q.cleanupPermits != 2 || f.accountCreates != 1 || f.jobCreates != 1 ||
		!slices.Equal(f.deletes, []string{"jobs", "serviceaccounts"}) || q.reports[len(q.reports)-1].State != "cleaned" {
		t.Fatalf("unexpected cleanup sequence: %v", f.requests)
	}
}

func checkWorker(t *testing.T, cfg Config, job nativeObject, order applicationpublish.Order) {
	t.Helper()
	template := job.Spec["template"].(fields)
	labels := template["metadata"].(fields)["labels"].(fields)
	pod := template["spec"].(fields)
	main := pod["containers"].([]any)[0].(fields)
	init := pod["initContainers"].([]any)[0].(fields)
	args := []any{"publish-application", order.AccountID, order.ApplicationID, order.Source, cfg.Registry, fixtureSAUID}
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
			q := &queueFixture{}
			if err := c.reconcile(t.Context(), q, fixtureClaim(invalid)); err == nil || len(f.requests) != 0 {
				t.Fatal("invalid order reached Kubernetes")
			}
			item := fixtureClaim(order)
			if err := c.reconcile(t.Context(), q, item); err != nil {
				t.Fatal(err)
			}
			f.Lock()
			f.override = test.edit
			f.requests = nil
			f.Unlock()
			item.State, item.AccountUID, item.JobUID = "running", fixtureSAUID, fixtureJobUID
			if err := c.reconcile(t.Context(), q, item); err == nil || len(q.reports) != 1 {
				t.Fatalf("accepted untrusted result: %v", err)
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
	q := &queueFixture{}
	if err := c.reconcile(t.Context(), q, fixtureClaim(fixtureOrder())); err == nil || len(q.reports) != 0 {
		t.Fatalf("accepted an unconfirmed Job: %v", err)
	}
}

func TestApplicationJobDoesNotPostWithoutItsCurrentPermit(t *testing.T) {
	f := &apiFixture{}
	c := newFixture(t, f)
	item := fixtureClaim(fixtureOrder())
	expired := item
	expired.Until = time.Now().Add(-time.Second)
	wrongInstallation := item
	wrongInstallation.Installation = "foreign"
	for _, invalid := range []applicationpublish.Claim{expired, wrongInstallation} {
		if err := c.reconcile(t.Context(), &queueFixture{}, invalid); err == nil || len(f.requests) != 0 {
			t.Fatalf("invalid claim reached Kubernetes: %v", err)
		}
	}
	q := &queueFixture{denyAfter: 1}
	if err := c.reconcile(t.Context(), q, item); err != nil || q.reports[0].State != "parked" {
		t.Fatalf("read-only reconciliation of an absent worker: %v", err)
	}
	client, err := c.api.session()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ensure(t.Context(), accountsPath, "serviceaccounts", "", serviceAccount("fixture", "fixture"), expired.Until); err == nil {
		t.Fatal("last writer accepted an expired permit")
	}
	if f.accountCreates != 0 || f.jobCreates != 0 {
		t.Fatal("a denied or expired grant created a worker")
	}
	q = &queueFixture{denyAfter: 2}
	if err := c.reconcile(t.Context(), q, item); err != nil || f.accountCreates != 1 || f.jobCreates != 0 ||
		!slices.Equal(f.deletes, []string{"serviceaccounts"}) {
		t.Fatalf("revocation between SA and Job did not clean up only the unused identity: %v", err)
	}
}

func TestApplicationJobRecoversCreationLostBeforeAcknowledgment(t *testing.T) {
	f := &apiFixture{}
	c := newFixture(t, f)
	q := &queueFixture{finishErr: errors.New("lost SQL confirmation")}
	item := fixtureClaim(fixtureOrder())
	if err := c.reconcile(t.Context(), q, item); err == nil || f.jobCreates != 1 {
		t.Fatalf("fixture did not lose the create acknowledgment: %v", err)
	}
	q.finishErr, q.denyAfter = nil, 1
	newClaim := item
	newClaim.ID = "restarted"
	if err := c.reconcile(t.Context(), q, newClaim); err != nil || f.jobCreates != 1 || q.permits != 2 ||
		q.reports[len(q.reports)-1].JobUID != fixtureJobUID {
		t.Fatalf("restart did not recover the exact existing Job before requesting new privileges: %v", err)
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
