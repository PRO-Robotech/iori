// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	scopedEffectNativeKubeEnv     = "IORI_TEST_NATIVE_EFFECT_KUBE_DIR"
	scopedEffectNativeKubeVersion = "v1.34.13+k3s1"
	scopedEffectKubeMaxBody       = 1 << 20
	nativeKubeEffectRelayBearer   = "native-effect-test-relay"
	nativeKubeProfileRelayBearer  = "native-profile-test-relay"
)

type scopedEffectNativeKubeProfile struct {
	Origin            string            `json:"origin"`
	ClusterID         string            `json:"clusterId"`
	Namespace         string            `json:"namespace"`
	NamespaceUID      string            `json:"namespaceUid"`
	Deployment        string            `json:"deployment"`
	DeploymentUID     string            `json:"deploymentUid"`
	ServiceAccount    string            `json:"serviceAccount"`
	ServiceAccountUID string            `json:"serviceAccountUid"`
	SelectorLabels    map[string]string `json:"selectorLabels"`
	Gate              string            `json:"gate"`
	Command           string            `json:"command"`
}

type scopedEffectNativeKubeRequest struct {
	Role    string
	Method  string
	Path    string
	Status  int
	AuditID string
}

type scopedEffectNativeKube struct {
	Backend            *kubeobserve.WorkloadFence
	Object             workloadfence.Object
	ServiceAccount     string
	ServiceAccountUID  string
	Gate, Command      string
	namespacePath      string
	serviceAccountPath string
	deploymentPath     string
	profileRelayURL    string
	profileRelayRoots  *x509.CertPool
	mu                 sync.Mutex
	requests           []scopedEffectNativeKubeRequest
}

// openScopedEffectNativeKube attaches the stock physical reader to a disposable
// K3s installation provisioned by the native runner. The three files in the
// private fixture directory are profile.json, ca.pem and read.token. The
// test-local TLS relay only forwards exact GETs to the real pinned API.
func openScopedEffectNativeKube(t *testing.T, record func(scopedEffectNativeKubeRequest)) *scopedEffectNativeKube {
	t.Helper()
	return openScopedNativeKube(t, record, false)
}

func openScopedNativeKube(t *testing.T, record func(scopedEffectNativeKubeRequest), withProfile bool) *scopedEffectNativeKube {
	t.Helper()
	directory := os.Getenv(scopedEffectNativeKubeEnv)
	if directory == "" {
		t.Skip("requires an explicit isolated K3s Effect fixture")
	}
	info, err := os.Lstat(directory)
	if err != nil || !filepath.IsAbs(directory) || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		t.Fatal("native Effect fixture requires an absolute private directory")
	}
	var profile scopedEffectNativeKubeProfile
	decoder := json.NewDecoder(bytes.NewReader(readScopedEffectKubeFile(t, directory, "profile.json", 16<<10)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("invalid native Effect Kubernetes profile")
	}
	validateScopedEffectKubeOrigin(t, profile.Origin)
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(readScopedEffectKubeFile(t, directory, "ca.pem", 64<<10)) {
		t.Fatal("invalid native Effect Kubernetes CA")
	}
	effectToken := readScopedNativeKubeToken(t, directory, "read.token")
	var profileToken string
	if withProfile {
		profileToken = readScopedNativeKubeToken(t, directory, "profile-read.token")
		if profileToken == effectToken {
			t.Fatal("native Profile and Effect must have separate Kubernetes credentials")
		}
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:    &tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS12},
			DisableCompression: true, TLSHandshakeTimeout: 2 * time.Second, MaxConnsPerHost: 4, MaxResponseHeaderBytes: 32 << 10,
		},
		Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	t.Cleanup(client.CloseIdleConnections)
	checkScopedEffectKubeVersion(t, client, profile.Origin, effectToken)

	fixture := &scopedEffectNativeKube{
		Object: workloadfence.Object{ClusterID: profile.ClusterID, Namespace: profile.Namespace, NamespaceUID: profile.NamespaceUID,
			Name: profile.Deployment, UID: profile.DeploymentUID},
		ServiceAccount: profile.ServiceAccount, ServiceAccountUID: profile.ServiceAccountUID,
		Gate: profile.Gate, Command: profile.Command,
		namespacePath:      "/api/v1/namespaces/" + profile.Namespace,
		serviceAccountPath: "/api/v1/namespaces/" + profile.Namespace + "/serviceaccounts/" + profile.ServiceAccount,
		deploymentPath:     "/apis/apps/v1/namespaces/" + profile.Namespace + "/deployments/" + profile.Deployment,
	}
	origin, roots := fixture.startRelay(t, client, profile.Origin, "effect", nativeKubeEffectRelayBearer, effectToken, record)
	if withProfile {
		fixture.profileRelayURL, fixture.profileRelayRoots = fixture.startRelay(t, client, profile.Origin, "profile",
			nativeKubeProfileRelayBearer, profileToken, record)
	}
	fixture.Backend, err = kubeobserve.NewWorkloadFence(kubeobserve.WorkloadFenceConfig{
		Config: kubeobserve.Config{Origin: origin, RootCAs: roots, Namespace: profile.Namespace,
			MatchLabels: profile.SelectorLabels, Timeout: 3 * time.Second,
			Credentials: func(ctx context.Context) (string, error) { return nativeKubeEffectRelayBearer, ctx.Err() }},
		Object: fixture.Object, SlotIdentity: &kubeobserve.WorkloadSlotIdentity{
			ServiceAccount: profile.ServiceAccount, ServiceAccountUID: profile.ServiceAccountUID, SelectorLabels: profile.SelectorLabels},
	})
	if err != nil || fixture.Gate == "" || fixture.Command == "" {
		t.Fatal("invalid native Effect Deployment slot pins")
	}
	return fixture
}

func readScopedNativeKubeToken(t *testing.T, directory, name string) string {
	t.Helper()
	raw := readScopedEffectKubeFile(t, directory, name, 16<<10)
	token := strings.TrimSpace(string(raw))
	clear(raw)
	if token == "" || strings.ContainsAny(token, " \r\n\t") {
		t.Fatalf("invalid native Kubernetes credential file %s", name)
	}
	return token
}

func (f *scopedEffectNativeKube) startRelay(t *testing.T, client *http.Client, origin, role, relayBearer, token string,
	record func(scopedEffectNativeKubeRequest)) (string, *x509.CertPool) {
	t.Helper()
	relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.forward(w, r, client, origin, role, relayBearer, token, record)
	}))
	t.Cleanup(relay.Close)
	roots := x509.NewCertPool()
	roots.AddCert(relay.Certificate())
	return relay.URL, roots
}

func (f *scopedEffectNativeKube) forward(w http.ResponseWriter, r *http.Request, client *http.Client, origin, role, relayBearer, token string,
	record func(scopedEffectNativeKubeRequest)) {
	path := r.URL.EscapedPath()
	allowed := path == f.namespacePath || path == f.serviceAccountPath || (role == "effect" && path == f.deploymentPath)
	authorization := r.Header.Values("Authorization")
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || !allowed ||
		len(authorization) != 1 || authorization[0] != "Bearer "+relayBearer {
		http.Error(w, "outside the native Kubernetes read scope", http.StatusForbidden)
		return
	}
	request := scopedEffectNativeKubeRequest{Role: role, Method: r.Method, Path: path}
	response, body, err := nativeScopedEffectKubeGET(r.Context(), client, origin, path, token)
	if err == nil {
		request.Status = response.StatusCode
		request.AuditID = response.Header.Get("Audit-Id")
	}
	f.mu.Lock()
	f.requests = append(f.requests, request)
	f.mu.Unlock()
	if record != nil {
		record(request)
	}
	if err != nil {
		http.Error(w, "native Kubernetes read failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", response.Header.Get("Content-Type"))
	w.WriteHeader(response.StatusCode)
	_, _ = w.Write(body)
}

func (f *scopedEffectNativeKube) Requests() []scopedEffectNativeKubeRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

func (f *scopedEffectNativeKube) AssertReadOrder(t *testing.T, after int) {
	t.Helper()
	all := f.Requests()
	if after < 0 || after > len(all) {
		t.Fatalf("native Effect GETs: invalid offset %d for %d requests", after, len(all))
	}
	f.assertPhysicalReads(t, all[after:], 1, false)
}

func (f *scopedEffectNativeKube) assertPhysicalReads(t *testing.T, requests []scopedEffectNativeKubeRequest, effects int, profile bool) {
	t.Helper()
	if err := f.checkPhysicalReads(requests, effects, profile); err != nil {
		t.Fatal(err)
	}
	for i, request := range requests {
		suffix := ""
		if request.Role == "profile" {
			suffix = " role=profile"
		}
		t.Logf("native Effect GET %d %s status=%d auditID=%s%s", i+1, request.Path, request.Status, request.AuditID, suffix)
	}
}

func (f *scopedEffectNativeKube) checkPhysicalReads(requests []scopedEffectNativeKubeRequest, effects int, profile bool) error {
	n, sa := f.namespacePath, f.serviceAccountPath
	want := slices.Repeat([]string{n, sa, f.deploymentPath, sa, n}, effects)
	effectEnd := len(want)
	if profile {
		want = append(want, n, sa, n)
	}
	if len(requests) != len(want) {
		return fmt.Errorf("native observation issued %d Kubernetes requests, want %d", len(requests), len(want))
	}
	// verifyOpeningIdentity waits for both GETs in parallel. The relay records
	// completion order. Only the first two paths of each Effect may swap.
	for start := 0; start < effectEnd; start += 5 {
		if requests[start].Path == sa {
			want[start], want[start+1] = sa, n
		}
	}
	seen := make(map[string]bool, len(requests))
	for i, request := range requests {
		role := "effect"
		if i >= effectEnd {
			role = "profile"
		}
		if request.Role != role || request.Method != http.MethodGet || request.Path != want[i] ||
			request.Status != http.StatusOK || request.AuditID == "" || seen[request.AuditID] {
			return fmt.Errorf("unexpected native Kubernetes request %d: %+v, want %s GET %s with status 200 and a fresh audit ID", i+1, request, role, want[i])
		}
		seen[request.AuditID] = true
	}
	return nil
}

func TestNativeObservationReadOrder(t *testing.T) {
	f := scopedEffectNativeKube{namespacePath: "/namespace", serviceAccountPath: "/sa", deploymentPath: "/deployment"}
	var records []scopedEffectNativeKubeRequest
	for i, path := range []string{"/sa", "/namespace", "/deployment", "/sa", "/namespace",
		"/namespace", "/sa", "/deployment", "/sa", "/namespace", "/namespace", "/sa", "/namespace"} {
		role := "effect"
		if i >= 10 {
			role = "profile"
		}
		records = append(records, scopedEffectNativeKubeRequest{Role: role, Method: http.MethodGet, Path: path, Status: http.StatusOK, AuditID: strconv.Itoa(i + 1)})
	}
	for _, swapFirst := range []bool{false, true} {
		for _, swapSecond := range []bool{false, true} {
			reads := slices.Clone(records)
			if swapFirst {
				reads[0], reads[1] = reads[1], reads[0]
			}
			if swapSecond {
				reads[5], reads[6] = reads[6], reads[5]
			}
			for _, span := range []int{5, 10, 13} {
				if err := f.checkPhysicalReads(reads[:span], span/5, span == 13); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for name, change := range map[string]func([]scopedEffectNativeKubeRequest){
		"duplicate opening":    func(r []scopedEffectNativeKubeRequest) { r[1].Path = r[0].Path },
		"premature deployment": func(r []scopedEffectNativeKubeRequest) { r[6], r[7] = r[7], r[6] },
		"reordered closing":    func(r []scopedEffectNativeKubeRequest) { r[3], r[4] = r[4], r[3] },
		"reordered profile":    func(r []scopedEffectNativeKubeRequest) { r[10], r[11] = r[11], r[10] },
		"wrong subject":        func(r []scopedEffectNativeKubeRequest) { r[11].Role = "effect" },
		"wrong verb":           func(r []scopedEffectNativeKubeRequest) { r[0].Method = http.MethodPost },
		"failed check":         func(r []scopedEffectNativeKubeRequest) { r[4].Status = http.StatusForbidden },
		"missing audit":        func(r []scopedEffectNativeKubeRequest) { r[6].AuditID = "" },
		"duplicate audit":      func(r []scopedEffectNativeKubeRequest) { r[9].AuditID = r[0].AuditID },
	} {
		t.Run(name, func(t *testing.T) {
			reads := slices.Clone(records)
			change(reads)
			if f.checkPhysicalReads(reads, 2, true) == nil {
				t.Fatal("accepted an invalid observation")
			}
		})
	}
	if f.checkPhysicalReads(records[:12], 2, true) == nil || f.checkPhysicalReads(records, 2, false) == nil {
		t.Fatal("accepted an incomplete or extra observation")
	}
}

func readScopedEffectKubeFile(t *testing.T, directory, name string, limit int64) []byte {
	t.Helper()
	path := filepath.Join(directory, name)
	meta, err := os.Lstat(path)
	if err != nil || !meta.Mode().IsRegular() || meta.Mode().Perm()&0077 != 0 || meta.Size() > limit {
		t.Fatalf("invalid private native Effect fixture file %s", name)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("could not open native Effect fixture file %s", name)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		t.Fatalf("could not read bounded native Effect fixture file %s", name)
	}
	return raw
}

func validateScopedEffectKubeOrigin(t *testing.T, raw string) {
	t.Helper()
	origin, err := url.Parse(raw)
	if err != nil || origin.Scheme != "https" || origin.User != nil || origin.Path != "" ||
		origin.RawQuery != "" || origin.Fragment != "" || origin.ForceQuery {
		t.Fatal("native Effect Kubernetes origin must be a loopback HTTPS endpoint")
	}
	ip := net.ParseIP(origin.Hostname())
	port, err := strconv.ParseUint(origin.Port(), 10, 16)
	if ip == nil || !ip.IsLoopback() || err != nil || port == 0 {
		t.Fatal("native Effect Kubernetes origin must have an explicitly forwarded loopback port")
	}
}

func checkScopedEffectKubeVersion(t *testing.T, client *http.Client, origin, token string) {
	t.Helper()
	response, body, err := nativeScopedEffectKubeGET(t.Context(), client, origin, "/version", token)
	var version struct {
		GitVersion string `json:"gitVersion"`
	}
	if err != nil || response.StatusCode != http.StatusOK || json.Unmarshal(body, &version) != nil ||
		version.GitVersion != scopedEffectNativeKubeVersion {
		t.Fatal("native Effect fixture did not serve the pinned K3s API version")
	}
}

func nativeScopedEffectKubeGET(ctx context.Context, client *http.Client, origin, path, token string) (*http.Response, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, scopedEffectKubeMaxBody+1))
	if err == nil && len(body) > scopedEffectKubeMaxBody {
		err = io.ErrShortBuffer
	}
	return response, body, err
}

func TestScopedEffectReadNativeKubernetesFence(t *testing.T) {
	fixture := openScopedEffectNativeKube(t, nil)
	observed, err := fixture.Backend.Read(t.Context())
	if err != nil || observed.Object != fixture.Object || observed.Gate != fixture.Gate ||
		observed.Command != fixture.Command || observed.ResourceVersion == "" {
		t.Fatalf("native Effect read did not confirm the pinned Deployment and markers: %v", err)
	}
	fixture.AssertReadOrder(t, 0)
}
