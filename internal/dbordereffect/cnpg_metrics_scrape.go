// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	cnpgMetricsAPI       = "operator.victoriametrics.com/v1beta1"
	cnpgMetricsNamespace = "prt-observability"
	cnpgMetricsPath      = "/apis/" + cnpgMetricsAPI + "/namespaces/" + cnpgMetricsNamespace + "/vmpodscrapes"
	cnpgMetricsLabel     = "iori.pro-robotech.io/scrape"
	cnpgMetricsOwner     = "app.kubernetes.io/managed-by"
	cnpgMetricsUID       = "iori.pro-robotech.io/cnpg-cluster-uid"
	cnpgMetricsOrder     = "iori.pro-robotech.io/cnpg-metrics-order"
	cnpgMetricsPage      = 32
	cnpgMetricsLimit     = 1 << 20
)

// CNPGTenantMetricsTarget is derived from an accepted order and a verified
// native Cluster UID. The order coordinates let GC recover without a journal
// of its own. They contain no database URI, credential, or certificate.
type CNPGTenantMetricsTarget struct {
	Namespace  NamespaceTarget
	Order      dborderowner.EffectOrder
	ClusterUID string
}

type cnpgMetricsOrderIdentity struct {
	Namespace NamespaceTarget          `json:"namespace"`
	Order     dborderowner.EffectOrder `json:"order"`
}

type cnpgMetricsObject struct {
	APIVersion string          `json:"apiVersion"`
	Kind       string          `json:"kind"`
	Metadata   cnpgMetricsMeta `json:"metadata"`
	Spec       map[string]any  `json:"spec"`
}

type cnpgMetricsMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	Labels            map[string]string `json:"labels"`
	Annotations       map[string]string `json:"annotations"`
	UID               string            `json:"uid,omitempty"`
	ResourceVersion   string            `json:"resourceVersion,omitempty"`
	DeletionTimestamp *time.Time        `json:"deletionTimestamp,omitempty"`
	OwnerReferences   []json.RawMessage `json:"ownerReferences,omitempty"`
}

func (t CNPGTenantMetricsTarget) object() (cnpgMetricsObject, error) {
	var empty cnpgMetricsObject
	if t.Namespace.Namespace != "prt-cnpg" || !observedNamespaceValid(t.Namespace) ||
		!jwsv1.ValidJTI(t.ClusterUID) || t.ClusterUID == t.Namespace.NamespaceUID {
		return empty, dborderowner.ErrDenied
	}
	name, err := cnpgOrderPlanClusterName(t.Namespace, t.Order)
	if err != nil {
		return empty, err
	}
	order, err := json.Marshal(cnpgMetricsOrderIdentity{Namespace: t.Namespace, Order: t.Order})
	if err != nil || len(order) > 2048 {
		return empty, dborderowner.ErrInvalid
	}
	metadata := cnpgMetricsMeta{
		Name: name, Namespace: cnpgMetricsNamespace,
		Labels:      map[string]string{cnpgMetricsLabel: "cnpg-tenant", cnpgMetricsOwner: "iori-controller", cnpgMetricsUID: t.ClusterUID},
		Annotations: map[string]string{cnpgMetricsOrder: string(order)},
	}
	keep := func(regex string, names ...string) map[string]any {
		return map[string]any{"action": "keep", "sourceLabels": cnpgMetricsLabels(names...), "regex": regex}
	}
	source := func(label, name string) map[string]any {
		return map[string]any{"sourceLabels": cnpgMetricsLabels(name), "targetLabel": label}
	}
	fixed := func(label, value string) map[string]any {
		return map[string]any{"targetLabel": label, "replacement": value}
	}
	endpoint := map[string]any{
		"port": "metrics", "path": "/metrics", "scheme": "https",
		"follow_redirects": false, "honorLabels": false, "honorTimestamps": false,
		"interval": "30s", "scrapeTimeout": "10s", "sampleLimit": float64(20000), "max_scrape_size": "4MiB",
		"tlsConfig": map[string]any{
			"caFile": "/etc/iori/cnpg/iori/ca.crt", "serverName": name + "-rw.prt-cnpg.svc",
		},
		"relabelConfigs": []any{
			keep(name, "__meta_kubernetes_pod_label_cnpg_io_cluster"),
			keep("postgres;9187", "__meta_kubernetes_pod_container_name", "__meta_kubernetes_pod_container_port_number"),
			fixed("cluster_id", t.Namespace.ClusterID),
			fixed("cnpg_cluster", name),
			fixed("cnpg_cluster_uid", t.ClusterUID),
			source("pod_uid", "__meta_kubernetes_pod_uid"),
			source("cnpg_role", "__meta_kubernetes_pod_label_cnpg_io_instanceRole"),
		},
		"metricRelabelConfigs": []any{keep("cnpg_.+", "__name__")},
	}
	return cnpgMetricsObject{APIVersion: cnpgMetricsAPI, Kind: "VMPodScrape", Metadata: metadata, Spec: map[string]any{
		"namespaceSelector":   map[string]any{"matchNames": []any{t.Namespace.Namespace}},
		"selector":            map[string]any{"matchLabels": map[string]any{"cnpg.io/podRole": "instance"}},
		"podMetricsEndpoints": []any{endpoint},
	}}, nil
}

func cnpgMetricsLabels(names ...string) []any {
	out := make([]any, len(names))
	for i, name := range names {
		out[i] = name
	}
	return out
}

func (o cnpgMetricsObject) matches(expected cnpgMetricsObject) bool {
	meta, want := o.Metadata, expected.Metadata
	return o.APIVersion == expected.APIVersion && o.Kind == expected.Kind &&
		meta.Name == want.Name && meta.Namespace == want.Namespace && jwsv1.ValidJTI(meta.UID) &&
		jwsv1.ValidID(meta.ResourceVersion) && len(meta.OwnerReferences) == 0 &&
		reflect.DeepEqual(meta.Labels, want.Labels) && reflect.DeepEqual(meta.Annotations, want.Annotations) &&
		reflect.DeepEqual(o.Spec, expected.Spec)
}

func (o cnpgMetricsObject) target() (CNPGTenantMetricsTarget, bool) {
	var identity cnpgMetricsOrderIdentity
	raw := o.Metadata.Annotations[cnpgMetricsOrder]
	if len(raw) == 0 || len(raw) > 2048 || json.Unmarshal([]byte(raw), &identity) != nil {
		return CNPGTenantMetricsTarget{}, false
	}
	target := CNPGTenantMetricsTarget{Namespace: identity.Namespace, Order: identity.Order, ClusterUID: o.Metadata.Labels[cnpgMetricsUID]}
	expected, err := target.object()
	return target, err == nil && o.matches(expected)
}

// CNPGTenantMetricsConfig enrolls the existing installation writer and pins
// its calls to the installed Kubernetes API server.
type CNPGTenantMetricsConfig struct {
	Origin, CAFile string
	RootCAs        *x509.CertPool
	ServerSPKI     [sha256.Size]byte
	Timeout        time.Duration
	Credentials    func(context.Context) (string, error)
}

type CNPGTenantMetricsScrapes struct {
	origin      string
	client      *http.Client
	credentials func(context.Context) (string, error)
}

func NewCNPGTenantMetricsScrapes(cfg CNPGTenantMetricsConfig) (*CNPGTenantMetricsScrapes, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Origin)
	if err != nil || origin != cfg.Origin || cfg.Timeout <= 0 || cfg.Timeout > 30*time.Second || cfg.Credentials == nil {
		return nil, dborderowner.ErrInvalid
	}
	transport, err := NewCNPGKubernetesTransport(cfg.CAFile, cfg.RootCAs, cfg.ServerSPKI)
	if err != nil {
		return nil, err
	}
	return &CNPGTenantMetricsScrapes{origin: origin, credentials: cfg.Credentials, client: &http.Client{
		Transport: transport, Timeout: cfg.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Ensure creates one immutable scrape. Recover from a lost CREATE response
// by reading the exact object, and leave any differently owned object alone.
func (s *CNPGTenantMetricsScrapes) Ensure(ctx context.Context, target CNPGTenantMetricsTarget, confirm func(context.Context) error) error {
	if confirm == nil {
		return dborderowner.ErrInvalid
	}
	want, err := target.object()
	if err != nil {
		return err
	}
	live, err := s.read(ctx, want.Metadata.Name)
	if err != nil {
		return err
	}
	if live == nil {
		if err := confirm(ctx); err != nil {
			return err
		}
		body, err := json.Marshal(want)
		if err != nil {
			return dborderowner.ErrInvalid
		}
		// The response is not proof. A fresh read recovers success or
		// conflict without blindly retrying the write.
		_, _, _ = s.exchange(ctx, http.MethodPost, cnpgMetricsPath+"?fieldValidation=Strict", body)
		live, err = s.read(ctx, want.Metadata.Name)
		if err != nil {
			return err
		}
	}
	if live == nil || live.Metadata.DeletionTimestamp != nil {
		return dborderowner.ErrUnavailable
	}
	if !live.matches(want) {
		return dborderowner.ErrConflict
	}
	return nil
}

// List recovers owned coordinates one page at a time. Even under this
// selector, ownership and the complete canonical spec are checked locally.
func (s *CNPGTenantMetricsScrapes) List(ctx context.Context, after string) ([]CNPGTenantMetricsTarget, string, error) {
	if len(after) > 4096 {
		return nil, "", dborderowner.ErrInvalid
	}
	params := url.Values{
		"labelSelector": {cnpgMetricsLabel + "=cnpg-tenant," + cnpgMetricsOwner + "=iori-controller"},
		"limit":         {"32"},
	}
	if after != "" {
		params.Set("continue", after)
	}
	raw, status, err := s.exchange(ctx, http.MethodGet, cnpgMetricsPath+"?"+params.Encode(), nil)
	if status == http.StatusGone {
		return nil, "", dborderowner.ErrConflict
	}
	var page struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []cnpgMetricsObject `json:"items"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(raw, &page) != nil ||
		page.APIVersion != cnpgMetricsAPI || page.Kind != "VMPodScrapeList" || len(page.Items) > cnpgMetricsPage ||
		len(page.Metadata.Continue) > 4096 || after != "" && page.Metadata.Continue == after {
		return nil, "", dborderowner.ErrUnavailable
	}
	result := make([]CNPGTenantMetricsTarget, 0, len(page.Items))
	for _, item := range page.Items {
		if target, ok := item.target(); ok {
			result = append(result, target)
		}
	}
	return result, page.Metadata.Continue, nil
}

// Remove takes fresh, affirmative retirement evidence after reading the
// exact owned object. Kubernetes preconditions fence a concurrent replacement.
func (s *CNPGTenantMetricsScrapes) Remove(ctx context.Context, target CNPGTenantMetricsTarget, retire func(context.Context) (bool, error)) error {
	if retire == nil {
		return dborderowner.ErrInvalid
	}
	want, err := target.object()
	if err != nil {
		return err
	}
	name := want.Metadata.Name
	live, err := s.read(ctx, name)
	if err != nil || live == nil {
		return err
	}
	if !live.matches(want) {
		return dborderowner.ErrConflict
	}
	if live.Metadata.DeletionTimestamp != nil {
		return dborderowner.ErrUnavailable
	}
	approved, err := retire(ctx)
	if err != nil || !approved {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "DeleteOptions",
		"preconditions": map[string]string{"uid": live.Metadata.UID, "resourceVersion": live.Metadata.ResourceVersion},
	})
	if err != nil {
		return dborderowner.ErrInvalid
	}
	_, _, _ = s.exchange(ctx, http.MethodDelete, cnpgMetricsPath+"/"+name, body)
	closing, err := s.read(ctx, name)
	if err != nil || closing == nil {
		return err
	}
	if closing.Metadata.UID != live.Metadata.UID {
		return dborderowner.ErrConflict
	}
	return dborderowner.ErrUnavailable
}

func (s *CNPGTenantMetricsScrapes) read(ctx context.Context, name string) (*cnpgMetricsObject, error) {
	raw, status, err := s.exchange(ctx, http.MethodGet, cnpgMetricsPath+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound && cnpgMetricsMissing(raw, name, "operator.victoriametrics.com", "vmpodscrapes") {
		return nil, nil
	}
	var object cnpgMetricsObject
	if status != http.StatusOK || json.Unmarshal(raw, &object) != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return &object, nil
}

func (s *CNPGTenantMetricsScrapes) exchange(ctx context.Context, method, path string, body []byte) ([]byte, int, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, 0, dborderowner.ErrUnavailable
	}
	token, err := s.credentials(ctx)
	if err != nil || ctx.Err() != nil || len(token) > maxCNPGWriterBearerBytes || !cnpgWriterBearer.MatchString(token) {
		return nil, 0, dborderowner.ErrUnavailable
	}
	return s.exchangeWithToken(ctx, token, method, path, body)
}

func (s *CNPGTenantMetricsScrapes) exchangeWithToken(ctx context.Context, token, method, path string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, s.origin+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, dborderowner.ErrInvalid
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = nil
	}
	res, err := s.client.Do(req)
	if err != nil {
		return nil, 0, dborderowner.ErrUnavailable
	}
	defer res.Body.Close()
	media, params, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if charset := params["charset"]; err != nil || media != "application/json" ||
		charset != "" && !strings.EqualFold(charset, "utf-8") || res.ContentLength > cnpgMetricsLimit {
		return nil, res.StatusCode, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, cnpgMetricsLimit+1))
	if err != nil || len(raw) > cnpgMetricsLimit || ctx.Err() != nil {
		return nil, res.StatusCode, dborderowner.ErrUnavailable
	}
	return raw, res.StatusCode, nil
}

func cnpgMetricsMissing(raw []byte, name, group, resource string) bool {
	var result struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Status     string `json:"status"`
		Reason     string `json:"reason"`
		Code       int    `json:"code"`
		Details    struct {
			Name  string `json:"name"`
			Group string `json:"group"`
			Kind  string `json:"kind"`
		} `json:"details"`
	}
	return json.Unmarshal(raw, &result) == nil && result.APIVersion == "v1" && result.Kind == "Status" &&
		result.Status == "Failure" && result.Reason == "NotFound" && result.Code == http.StatusNotFound &&
		result.Details.Name == name && result.Details.Group == group && result.Details.Kind == resource
}
