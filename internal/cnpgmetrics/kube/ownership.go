// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kube

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	ReaderUsername = "system:serviceaccount:prt-cnpg:iori-cnpg-item-reader"
	cnpgAPI        = "postgresql.cnpg.io/v1"
	corePath       = "/api/v1/namespaces/"
	cnpgPath       = "/apis/" + cnpgAPI + "/namespaces/" + namespace + "/"
	namespace      = contract.Namespace
	database       = contract.Database
	kubeReadLimit  = 512 << 10
	maxTokenBytes  = 16 << 10
)

var bearerToken = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

// Target is derived by Iori API after authorizing the source environment and
// verifying the exact current WAL-backed database publication.
type Target struct {
	ClusterID, NamespaceUID, ClusterName, ClusterUID, DatabaseName, DatabaseUID string
	PublishedAt                                                                 time.Time
}

func TargetFromPublication(publication dborderowner.Publication, decisionID string) (Target, error) {
	key, resources := publication.Key, publication.Resources
	address := key.Scope.Address
	source := databaseidentity.SourceID(key.Scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, key.RequestID)
	if source == "" || source != publication.Binding.SourceID || publication.Binding.LogicalVersion != "initial" ||
		!workloaddelivery.ValidMaterialDigest(publication.SourceDigest) || !workloaddelivery.ValidMaterialDigest(publication.EvidenceDigest) ||
		!jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		return Target{}, contract.ErrOwnership
	}
	infra := dbordereffect.NamespaceTarget{Scope: key.Scope, ClusterID: resources.ClusterID, Namespace: namespace, NamespaceUID: resources.NamespaceUID}
	native, err := dbordereffect.CNPGMaterialTargetForOrder(infra, dborderowner.EffectOrder{
		Key: key, DecisionID: decisionID, AttemptID: publication.AttemptID,
	})
	if err != nil || native.Database != database {
		return Target{}, contract.ErrOwnership
	}
	target := Target{ClusterID: resources.ClusterID, NamespaceUID: resources.NamespaceUID, ClusterName: native.ClusterName,
		ClusterUID: resources.DatabaseClusterUID, DatabaseName: native.DatabaseName, DatabaseUID: resources.DatabaseUID,
		PublishedAt: publication.PublishedAt.UTC()}
	if !target.valid(time.Now()) {
		return Target{}, contract.ErrOwnership
	}
	return target, nil
}

func (t Target) valid(now time.Time) bool {
	return jwsv1.ValidID(t.ClusterID) && jwsv1.ValidJTI(t.NamespaceUID) && contract.ValidClusterName(t.ClusterName) &&
		jwsv1.ValidJTI(t.ClusterUID) && jwsv1.ValidJTI(t.DatabaseUID) && t.DatabaseName == t.ClusterName+"-application" &&
		t.NamespaceUID != t.ClusterUID && t.NamespaceUID != t.DatabaseUID && t.DatabaseUID != t.ClusterUID &&
		!t.PublishedAt.IsZero() && !t.PublishedAt.After(now)
}

func (t Target) Matches(o Ownership) bool {
	return o.ClusterID == t.ClusterID && o.ClusterName == t.ClusterName && o.ClusterUID == t.ClusterUID &&
		o.DatabaseUID == t.DatabaseUID && !o.Since.Before(t.PublishedAt)
}

type Ownership = contract.Ownership

type OwnershipReaderConfig struct {
	Origin, CAFile string
	Roots          *x509.CertPool
	ServerSPKI     [sha256.Size]byte
	ReaderUID      string
	Credentials    func(context.Context) (string, error)
	Timeout        time.Duration
}

type OwnershipReader struct {
	config OwnershipReaderConfig
	client *http.Client
}

func NewOwnershipReader(config OwnershipReaderConfig) (*OwnershipReader, error) {
	origin, err := ioriclient.NormalizeOrigin(config.Origin)
	if err != nil || origin != config.Origin || !jwsv1.ValidJTI(config.ReaderUID) || config.Credentials == nil ||
		config.Timeout <= 0 || config.Timeout > contract.MaxOwnershipLifetime {
		return nil, contract.ErrOwnership
	}
	transport, err := dbordereffect.NewCNPGKubernetesTransport(config.CAFile, config.Roots, config.ServerSPKI)
	if err != nil {
		return nil, contract.ErrOwnership
	}
	return &OwnershipReader{config: config, client: &http.Client{Transport: transport, Timeout: config.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type kubeMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	UID               string            `json:"uid"`
	ResourceVersion   string            `json:"resourceVersion"`
	CreationTimestamp time.Time         `json:"creationTimestamp"`
	DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
	Labels            map[string]string `json:"labels"`
	OwnerReferences   []struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		UID        string `json:"uid"`
		Controller bool   `json:"controller"`
	} `json:"ownerReferences"`
}

type kubeObject[S any] struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Metadata   kubeMeta `json:"metadata"`
	Status     S        `json:"status"`
}

func (m kubeMeta) matches(namespace, name, uid string) bool {
	return m.Namespace == namespace && m.Name == name && m.UID == uid && jwsv1.ValidID(m.ResourceVersion) && m.DeletionTimestamp == nil
}

type clusterStatus struct {
	InstanceNames           []string  `json:"instanceNames"`
	CurrentPrimary          string    `json:"currentPrimary"`
	TargetPrimary           string    `json:"targetPrimary"`
	CurrentPrimaryTimestamp time.Time `json:"currentPrimaryTimestamp"`
}

type primaryObservation struct {
	name           string
	since, created time.Time
}

func (r *OwnershipReader) Observe(ctx context.Context, target Target) (Ownership, error) {
	return r.observe(ctx, target, true)
}

// ObserveLogs confirms the same PostgreSQL lifetime without requiring an
// enabled exporter. Container logs come from the existing CRI log source.
func (r *OwnershipReader) ObserveLogs(ctx context.Context, target Target) (Ownership, error) {
	return r.observe(ctx, target, false)
}

func (r *OwnershipReader) observe(ctx context.Context, target Target, exporter bool) (Ownership, error) {
	var empty Ownership
	observedAt := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || !target.valid(observedAt) {
		return empty, contract.ErrOwnership
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	token, err := r.config.Credentials(ctx)
	if err != nil || ctx.Err() != nil || len(token) > maxTokenBytes || !bearerToken.MatchString(token) {
		return empty, contract.ErrUnavailable
	}
	if err := r.identity(ctx, token); err != nil {
		return empty, err
	}
	if err := r.namespace(ctx, token, target.NamespaceUID); err != nil {
		return empty, err
	}
	before, err := r.primary(ctx, token, target, exporter)
	if err != nil {
		return empty, err
	}
	databaseCreated, err := r.database(ctx, token, target)
	if err != nil {
		return empty, err
	}
	if databaseCreated.Before(before.created) {
		return empty, contract.ErrOwnership
	}
	owned, err := r.pod(ctx, token, target, before)
	if err != nil {
		return empty, err
	}
	after, err := r.primary(ctx, token, target, exporter)
	if err != nil {
		return empty, err
	}
	if after != before {
		return empty, contract.ErrOwnership
	}
	if err := r.namespace(ctx, token, target.NamespaceUID); err != nil {
		return empty, err
	}
	if databaseCreated.After(owned.Since) {
		owned.Since = databaseCreated
	}
	// The upper bound precedes every read. Events emitted while the proof
	// was being assembled are eligible only after a later observation.
	owned.ObservedAt = observedAt
	owned.FreshUntil = observedAt.Add(contract.MaxOwnershipLifetime)
	if ctx.Err() != nil || !owned.Valid(time.Now()) {
		return empty, contract.ErrOwnership
	}
	return owned, nil
}

func (r *OwnershipReader) primary(ctx context.Context, token string, target Target, exporter bool) (primaryObservation, error) {
	var cluster struct {
		kubeObject[clusterStatus]
		Spec struct {
			Monitoring struct {
				TLS struct {
					Enabled bool `json:"enabled"`
				} `json:"tls"`
				DisableDefaultQueries *bool `json:"disableDefaultQueries"`
			} `json:"monitoring"`
		} `json:"spec"`
	}
	if err := r.exchange(ctx, token, cnpgPath+"clusters/"+target.ClusterName, "", &cluster); err != nil {
		return primaryObservation{}, err
	}
	status := cluster.Status
	monitoring := cluster.Spec.Monitoring
	if exporter && (!monitoring.TLS.Enabled || monitoring.DisableDefaultQueries == nil || *monitoring.DisableDefaultQueries) ||
		cluster.APIVersion != cnpgAPI || cluster.Kind != "Cluster" || !cluster.Metadata.matches(namespace, target.ClusterName, target.ClusterUID) ||
		!contract.ValidPodName(target.ClusterName, status.CurrentPrimary) || status.TargetPrimary != status.CurrentPrimary ||
		!slices.Contains(status.InstanceNames, status.CurrentPrimary) || cluster.Metadata.CreationTimestamp.IsZero() ||
		status.CurrentPrimaryTimestamp.IsZero() || status.CurrentPrimaryTimestamp.Before(cluster.Metadata.CreationTimestamp) {
		return primaryObservation{}, contract.ErrOwnership
	}
	return primaryObservation{name: status.CurrentPrimary, since: status.CurrentPrimaryTimestamp.UTC(), created: cluster.Metadata.CreationTimestamp.UTC()}, nil
}

func (r *OwnershipReader) database(ctx context.Context, token string, target Target) (time.Time, error) {
	var entry struct {
		kubeObject[json.RawMessage]
		Spec struct {
			Name    string `json:"name"`
			Cluster struct {
				Name string `json:"name"`
			} `json:"cluster"`
		} `json:"spec"`
	}
	if err := r.exchange(ctx, token, cnpgPath+"databases/"+target.DatabaseName, "", &entry); err != nil {
		return time.Time{}, err
	}
	if entry.APIVersion != cnpgAPI || entry.Kind != "Database" || !entry.Metadata.matches(namespace, target.DatabaseName, target.DatabaseUID) ||
		entry.Spec.Name != database || entry.Spec.Cluster.Name != target.ClusterName || entry.Metadata.CreationTimestamp.IsZero() {
		return time.Time{}, contract.ErrOwnership
	}
	return entry.Metadata.CreationTimestamp.UTC(), nil
}

type podStatus struct {
	Phase      string `json:"phase"`
	Conditions []struct {
		Type   string `json:"type"`
		Status string `json:"status"`
	} `json:"conditions"`
	Containers []struct {
		Name  string `json:"name"`
		Ready bool   `json:"ready"`
		State struct {
			Running *struct {
				StartedAt time.Time `json:"startedAt"`
			} `json:"running"`
		} `json:"state"`
	} `json:"containerStatuses"`
}

func (r *OwnershipReader) pod(ctx context.Context, token string, target Target, primary primaryObservation) (Ownership, error) {
	var empty Ownership
	var pod kubeObject[podStatus]
	if err := r.exchange(ctx, token, corePath+namespace+"/pods/"+primary.name, "", &pod); err != nil {
		return empty, err
	}
	m := pod.Metadata
	if pod.APIVersion != "v1" || pod.Kind != "Pod" || !m.matches(namespace, primary.name, m.UID) || !jwsv1.ValidJTI(m.UID) ||
		m.UID == target.ClusterUID || m.UID == target.DatabaseUID || m.CreationTimestamp.Before(primary.created) ||
		m.Labels["cnpg.io/cluster"] != target.ClusterName || m.Labels["cnpg.io/podRole"] != "instance" ||
		m.Labels["cnpg.io/instanceRole"] != "primary" || pod.Status.Phase != "Running" || len(m.OwnerReferences) != 1 {
		return empty, contract.ErrOwnership
	}
	owner := m.OwnerReferences[0]
	if !owner.Controller || owner.APIVersion != cnpgAPI || owner.Kind != "Cluster" || owner.Name != target.ClusterName || owner.UID != target.ClusterUID {
		return empty, contract.ErrOwnership
	}
	ready := false
	for _, condition := range pod.Status.Conditions {
		if condition.Type == "Ready" {
			ready = condition.Status == "True"
		}
	}
	if !ready {
		return empty, contract.ErrOwnership
	}
	for _, container := range pod.Status.Containers {
		if container.Name != "postgres" {
			continue
		}
		running := container.State.Running
		if !container.Ready || running == nil || running.StartedAt.Before(m.CreationTimestamp) {
			return empty, contract.ErrOwnership
		}
		since := target.PublishedAt.UTC()
		for _, at := range []time.Time{primary.since, m.CreationTimestamp.UTC(), running.StartedAt.UTC()} {
			if at.After(since) {
				since = at
			}
		}
		return Ownership{ClusterID: target.ClusterID, ClusterName: target.ClusterName, ClusterUID: target.ClusterUID,
			DatabaseUID: target.DatabaseUID, PodName: primary.name, PodUID: m.UID, Since: since}, nil
	}
	return empty, contract.ErrOwnership
}

func (r *OwnershipReader) identity(ctx context.Context, token string) error {
	var review struct {
		APIVersion, Kind string
		Status           struct {
			UserInfo struct{ Username, UID string }
		}
	}
	if err := r.exchange(ctx, token, "/apis/authentication.k8s.io/v1/selfsubjectreviews",
		`{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`, &review); err != nil {
		return err
	}
	if review.APIVersion != "authentication.k8s.io/v1" || review.Kind != "SelfSubjectReview" ||
		review.Status.UserInfo.Username != ReaderUsername || review.Status.UserInfo.UID != r.config.ReaderUID {
		return contract.ErrOwnership
	}
	return nil
}

func (r *OwnershipReader) namespace(ctx context.Context, token, uid string) error {
	var ns kubeObject[struct{ Phase string }]
	if err := r.exchange(ctx, token, corePath+namespace, "", &ns); err != nil {
		return err
	}
	if ns.APIVersion != "v1" || ns.Kind != "Namespace" || !ns.Metadata.matches("", namespace, uid) || ns.Status.Phase != "Active" {
		return contract.ErrOwnership
	}
	return nil
}

func (r *OwnershipReader) exchange(ctx context.Context, token, path, body string, result any) error {
	method, status := http.MethodGet, http.StatusOK
	if body != "" {
		method, status = http.MethodPost, http.StatusCreated
	}
	req, err := http.NewRequestWithContext(ctx, method, r.config.Origin+path, strings.NewReader(body))
	if err != nil {
		return contract.ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Cache-Control", "no-store")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = nil
	}
	reply, err := r.client.Do(req)
	if err != nil {
		return contract.ErrUnavailable
	}
	defer reply.Body.Close()
	content, _, err := mime.ParseMediaType(reply.Header.Get("Content-Type"))
	if err != nil || content != "application/json" || reply.StatusCode != status || reply.ContentLength > kubeReadLimit {
		return contract.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(reply.Body, kubeReadLimit+1))
	if err != nil || len(raw) > kubeReadLimit || ctx.Err() != nil || json.Unmarshal(raw, result) != nil {
		return contract.ErrUnavailable
	}
	return nil
}
