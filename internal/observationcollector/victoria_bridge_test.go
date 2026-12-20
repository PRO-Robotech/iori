// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observationquery"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	bridgeMetricsHost = "vmsingle-iori-observability.prt-observability.svc:8428"
	bridgeLogsHost    = "vlsingle-iori-observability.prt-observability.svc:9428"
)

func TestManagedEnvoyObservationsThroughVictoriaAndPublicGET(t *testing.T) {
	address := store.Address{
		AccountID: "acc-00000000000000001", ProjectID: "prj-00000000000000002",
		ApplicationID: "iap-00000000000000003", EnvironmentID: "ien-00000000000000004",
	}
	foreign := address
	foreign.EnvironmentID = "ien-00000000000000005"
	targetRoute, foreignRoute := bridgeRoute(1, address), bridgeRoute(2, foreign)
	tenant := observationregistry.Tenant{AccountID: 17, ProjectID: 31}
	registry := addRoute(t, observationregistry.New(), targetRoute, tenant)
	registry = addRoute(t, registry, foreignRoute, tenant)
	read := func() (*observationregistry.Registry, error) { return registry, nil }

	start := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	events := []bridgeEvent{
		{route: targetRoute, at: start.Add(123456789 * time.Nanosecond), instance: uidFixture(1), status: 200, sent: 184},
		{route: foreignRoute, at: start.Add(987654321 * time.Nanosecond), instance: uidFixture(2), status: 503, sent: 7981},
		{route: targetRoute, at: start.Add(5*time.Second + time.Millisecond), instance: uidFixture(1), status: 200, sent: 239},
	}
	logQuery := ingresslogs.Query{Start: start.Unix(), End: start.Add(15 * time.Second).Unix(), Limit: 5}
	metricsQuery := appmetrics.Query{Start: logQuery.End, End: logQuery.End + 15, Step: 15}
	logs := newBridgeLogs(t, address, logQuery, events)
	metrics := newBridgeMetrics(t, address, metricsQuery, start, events[0], events[1])
	logBackend, metricBackend := httptest.NewServer(logs), httptest.NewServer(metrics)
	defer logBackend.Close()
	defer metricBackend.Close()
	dial := bridgeDial(t, logBackend, metricBackend)
	collectorHTTP := newHTTPClient()
	defer collectorHTTP.CloseIdleConnections()
	collectorHTTP.Transport.(*http.Transport).DialContext = dial
	collector := newCollector(read, sinks{client: collectorHTTP, logsURL: logsEndpoint, metricURL: metricsEndpoint})
	now := start
	collector.clock = func() time.Time { return now }

	// The first delivery includes a different confirmed environment in the same
	// numeric tenant. Those rows must be stored, but must not reach this caller.
	requireStatus(t, collector, events[0].vector()+"\n"+events[1].vector()+"\n", http.StatusNoContent)
	now = start.Add(time.Second)
	collector.flushMetrics(t.Context())
	now = start.Add(5 * time.Second)
	requireStatus(t, collector, events[2].vector()+"\n", http.StatusNoContent)
	now = start.Add(6 * time.Second)
	collector.flushMetrics(t.Context())
	if collector.dropped.logs.Load() != 0 || collector.dropped.metrics.Load() != 0 {
		t.Fatal("collector dropped accepted data")
	}

	proxy, credentials := bridgeProxy(t, read, dial)
	metricClient, err := appmetrics.New(proxy+"/api/v1/query_range", credentials)
	if err != nil {
		t.Fatal(err)
	}
	logClient, err := ingresslogs.New(proxy+"/select/logsql/query", credentials)
	if err != nil {
		t.Fatal(err)
	}
	api := bridgeAPI(t, address, foreign, metricClient, logClient)

	logParams := url.Values{"start": {fmt.Sprint(logQuery.Start)}, "end": {fmt.Sprint(logQuery.End)}, "limit": {"5"}}
	got := bridgeGET[ingresslogs.Page](t, api, address, "ingressLogs", logParams, http.StatusOK)
	want := []ingresslogs.Event{events[0].public(), events[2].public()}
	if got.Query != logQuery || !slices.Equal(got.Events, want) {
		t.Fatalf("ingress log page = %+v, want events %+v", got, want)
	}
	bridgeGET[ingresslogs.Page](t, api, foreign, "ingressLogs", logParams, http.StatusNotFound)

	for _, signal := range []string{"request-rate", "http-5xx-rate"} {
		metricsQuery.Metric = signal
		params := url.Values{
			"metric": {signal}, "start": {fmt.Sprint(metricsQuery.Start)},
			"end": {fmt.Sprint(metricsQuery.End)}, "step": {"15"},
		}
		got := bridgeGET[appmetrics.Series](t, api, address, "metrics", params, http.StatusOK)
		wantRate := 2.0 / 6.001
		if signal == "http-5xx-rate" {
			wantRate = 0
		}
		want := []appmetrics.Sample{{Timestamp: metricsQuery.Start, Value: wantRate}, {Timestamp: metricsQuery.End, Value: wantRate}}
		if got.Query != metricsQuery || !slices.EqualFunc(got.Samples, want, func(got, want appmetrics.Sample) bool {
			if want.Value == 0 {
				return got == want
			}
			return got.Timestamp == want.Timestamp && math.Abs(got.Value-want.Value) < 1e-12
		}) {
			t.Fatalf("%s response = %+v, want %+v", signal, got, want)
		}
		bridgeGET[appmetrics.Series](t, api, foreign, "metrics", params, http.StatusNotFound)
	}
	logs.verify(t, 2, 1, len(events))
	metrics.verify(t, 2, 2, 9)
}

func bridgeRoute(index int, address store.Address) kubeobserve.ManagedHTTPSAccessLogBinding {
	route := routeFixture(index)
	route.NamespaceUID = uidFixture(10)
	route.Gateway.Namespace = address.AccountID
	route.HTTPRoute.Namespace = address.AccountID
	route.Address = kubeobserve.RouteReferenceAddress{
		AccountID: address.AccountID, ProjectID: address.ProjectID,
		ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
	}
	return route
}

type bridgeEvent struct {
	route        kubeobserve.ManagedHTTPSAccessLogBinding
	at           time.Time
	instance     string
	status, sent int64
}

func (e bridgeEvent) vector() string {
	return fmt.Sprintf(`{"timestamp":%q,"pod_uid":%q,"gateway_namespace":%q,"gateway_name":%q,"record":{"schema":"iori.gateway.access.v2","request_start":"%d.%09d","route_resource_count":"1","route_kind":"HTTPRoute","route_namespace":%q,"route_name":%q,"route_binding":%q,"method":"GET","status":%d,"duration_ms":"025","bytes_received":14,"bytes_sent":%d}}`,
		e.at.Add(10*time.Second).Format(time.RFC3339Nano), e.instance, e.route.Gateway.Namespace, e.route.Gateway.Name,
		e.at.Unix(), e.at.Nanosecond(), e.route.HTTPRoute.Namespace, e.route.HTTPRoute.Name, e.route.Digest, e.status, e.sent)
}

func (e bridgeEvent) public() ingresslogs.Event {
	return ingresslogs.Event{Timestamp: e.at, Method: "GET", Status: e.status, DurationMS: 25, BytesReceived: 14, BytesSent: e.sent}
}

func bridgeDial(t *testing.T, logs, metrics *httptest.Server) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	destinations := map[string]string{
		bridgeLogsHost: logs.Listener.Addr().String(), bridgeMetricsHost: metrics.Listener.Addr().String(),
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		target, ok := destinations[address]
		if !ok {
			t.Errorf("unexpected Victoria address %q", address)
			return nil, errors.New("unexpected Victoria address")
		}
		return new(net.Dialer).DialContext(ctx, network, target)
	}
}

func bridgeProxy(t *testing.T, read func() (*observationregistry.Registry, error),
	dial func(context.Context, string, string) (net.Conn, error),
) (string, *tls.Config) {
	t.Helper()
	transport := &http.Transport{DialContext: dial, DisableCompression: true}
	t.Cleanup(transport.CloseIdleConnections)
	tlsFiles, credentials := bridgeTLS(t)
	proxy := httptest.NewUnstartedServer(nil)
	proxy.Config = observationquery.NewServer(read, transport, tlsFiles[0], tlsFiles[1], tlsFiles[2])
	proxy.TLS = proxy.Config.TLSConfig
	proxy.StartTLS()
	t.Cleanup(proxy.Close)
	return proxy.URL, credentials
}

func bridgeTLS(t *testing.T) ([3]string, *tls.Config) {
	t.Helper()
	key, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := url.Parse("spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy")
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, URIs: []*url.URL{identity},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key, private)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	files := [3]string{}
	dir := t.TempDir()
	for i, file := range []pem.Block{{Type: "CERTIFICATE", Bytes: der}, {Type: "PRIVATE KEY", Bytes: privateDER}, {Type: "CERTIFICATE", Bytes: der}} {
		files[i] = filepath.Join(dir, strconv.Itoa(i))
		if err := os.WriteFile(files[i], pem.EncodeToMemory(&file), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return files, &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}}
}

type bridgeAccess struct{ allowed string }

func (bridgeAccess) Authenticate(_ context.Context, bearer string) (access.Actor, error) {
	if bearer != "bridge-test-credential" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{
		SubjectID: "user:usr-00000000000000001", ClientID: "bridge-fixture", Level: 2, ExpiresAt: time.Now().Add(time.Minute),
	}, nil
}

func (auth bridgeAccess) Check(_ context.Context, actor access.Actor, object, permission string) (bool, error) {
	return actor.SubjectID == "user:usr-00000000000000001" && object == "iori_environment:"+auth.allowed &&
		(permission == "v_readingresslogs" || permission == "v_readrevisionstatus"), nil
}

type bridgeRepository struct {
	service.Repository
	environments map[string]store.Address
}

func (repo bridgeRepository) GetEnvironment(_ context.Context, id string) (store.Environment, error) {
	address, ok := repo.environments[id]
	if !ok {
		return store.Environment{}, store.ErrNotFound
	}
	return store.Environment{Address: address, Confirmed: true}, nil
}

func (repo bridgeRepository) Confirmed(_ context.Context, address store.Address) (bool, error) {
	return repo.environments[address.EnvironmentID] == address, nil
}

func (bridgeRepository) CheckWithEvidence(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, error) {
	return "", time.Time{}, errors.New("unexpected manifest lookup during observation GET")
}

func bridgeAPI(t *testing.T, address, foreign store.Address, metrics *appmetrics.Client, logs *ingresslogs.Client) http.Handler {
	t.Helper()
	repo := bridgeRepository{environments: map[string]store.Address{
		address.EnvironmentID: address, foreign.EnvironmentID: foreign,
	}}
	auth := bridgeAccess{allowed: address.EnvironmentID}
	keys, err := service.NewPreconditionKeys("v1", map[string][]byte{"v1": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, auth, repo, repo, keys,
		service.SpecRules{CurrentVersion: spec.Version3, Normalize: spec.NormalizeV1})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithApplicationMetrics(metrics)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithIngressLogs(logs)
	if err != nil {
		t.Fatal(err)
	}
	api, err := apihttp.New(svc, auth, false)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func bridgeGET[T any](t *testing.T, api http.Handler, address store.Address, name string, params url.Values, status int) T {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"/iori/v1/environments/"+address.EnvironmentID+"/"+name+"?"+params.Encode(), nil)
	request.Header.Set("Authorization", "Bearer bridge-test-credential")
	request.Header.Set("AccountID", "99")
	request.Header.Set("ProjectID", "98")
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != status {
		t.Fatalf("GET %s returned %d, want %d: %s", name, response.Code, status, response.Body)
	}
	var result T
	if status == http.StatusOK {
		media, _, err := mime.ParseMediaType(response.Header().Get("Content-Type"))
		if err != nil || media != "application/json" {
			t.Fatalf("GET %s Content-Type = %s", name, response.Header().Get("Content-Type"))
		}
		decoder := json.NewDecoder(response.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&result); err != nil {
			t.Fatalf("GET %s returned an unexpected public payload: %v", name, err)
		}
	} else if body := response.Body.String(); !strings.Contains(body, "target not found") ||
		strings.Contains(body, "7981") || strings.Contains(body, address.EnvironmentID) {
		t.Fatalf("GET %s disclosed hidden observation details: %s", name, body)
	}
	return result
}
