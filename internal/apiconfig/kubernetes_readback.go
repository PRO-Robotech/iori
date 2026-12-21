// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

var deploymentReadbackDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type deploymentReadbackScope struct {
	InstallationID string `json:"installationId"`
	TargetID       string `json:"targetId"`
	AccountID      string `json:"accountId"`
	ProjectID      string `json:"projectId"`
	ApplicationID  string `json:"applicationId"`
	EnvironmentID  string `json:"environmentId"`
	ComponentID    string `json:"componentId"`
	ClusterID      string `json:"clusterId"`
}

func (s deploymentReadbackScope) valid() bool {
	return jwsv1.ValidID(s.InstallationID) && jwsv1.ValidID(s.TargetID) &&
		jwsv1.ValidID(s.AccountID) && jwsv1.ValidID(s.ProjectID) && jwsv1.ValidID(s.ApplicationID) &&
		jwsv1.ValidID(s.EnvironmentID) && jwsv1.ValidID(s.ComponentID) && jwsv1.ValidID(s.ClusterID)
}

type deploymentReadbackConfiguration struct {
	Version                int                          `json:"version"`
	InstallationID         string                       `json:"installationId"`
	TargetID               string                       `json:"targetId"`
	ControllerObservations *workloadObservationEndpoint `json:"controllerObservations,omitempty"`
	Timeout                Duration                     `json:"timeout"`
	Listener               workloadReadbackListener     `json:"listener"`
	Fence                  *deploymentFenceReadback     `json:"fence,omitempty"`
}

type deploymentFenceReadback struct {
	ControllerID string                    `json:"controllerId"`
	Database     Database                  `json:"database"`
	WAL          WALConfig                 `json:"wal"`
	Install      installationFenceReadback `json:"install"`
}

type installationFenceReadback struct {
	ClusterID       string   `json:"clusterId"`
	SystemAccountID string   `json:"systemAccountId"`
	ReaderURIs      []string `json:"readerUris"`
}

type deploymentReadbackRequest struct {
	Version           int                     `json:"version"`
	Scope             deploymentReadbackScope `json:"scope"`
	Ordinary          bool                    `json:"ordinary,omitempty"`
	Generation        int64                   `json:"generation"`
	Revision          int64                   `json:"revision"`
	Replicas          int64                   `json:"replicas"`
	CommandMarker     string                  `json:"commandMarker"`
	LaunchPlanDigest  string                  `json:"launchPlanDigest"`
	ProfileDigest     string                  `json:"profileDigest"`
	ManifestReference string                  `json:"manifestReference"`
}

type deploymentReadbackPod struct {
	UID             kubeobserve.UID             `json:"uid"`
	ResourceVersion kubeobserve.ResourceVersion `json:"resourceVersion"`
	Ready           bool                        `json:"ready"`
}

func (p *deploymentReadbackPod) UnmarshalJSON(raw []byte) error {
	var wire struct {
		UID             kubeobserve.UID             `json:"uid"`
		ResourceVersion kubeobserve.ResourceVersion `json:"resourceVersion"`
		Ready           *bool                       `json:"ready"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil || wire.Ready == nil {
		return errors.New("Kubernetes readback Pod must report its readiness")
	}
	*p = deploymentReadbackPod{UID: wire.UID, ResourceVersion: wire.ResourceVersion, Ready: *wire.Ready}
	return nil
}

type deploymentReadbackResponse struct {
	Version                   int                         `json:"version"`
	Scope                     deploymentReadbackScope     `json:"scope"`
	Ordinary                  bool                        `json:"ordinary,omitempty"`
	Generation                int64                       `json:"generation"`
	Revision                  int64                       `json:"revision"`
	CommandMarker             string                      `json:"commandMarker"`
	ManifestReference         string                      `json:"manifestReference"`
	LaunchPlanDigest          string                      `json:"launchPlanDigest"`
	ProfileDigest             string                      `json:"profileDigest"`
	ObservedAt                string                      `json:"observedAt"`
	NamespaceUID              kubeobserve.UID             `json:"namespaceUid"`
	ServiceAccountUID         kubeobserve.UID             `json:"serviceAccountUid"`
	DeploymentUID             kubeobserve.UID             `json:"deploymentUid"`
	DeploymentResourceVersion kubeobserve.ResourceVersion `json:"deploymentResourceVersion"`
	ReplicaSetUID             kubeobserve.UID             `json:"replicaSetUid"`
	ReplicaSetResourceVersion kubeobserve.ResourceVersion `json:"replicaSetResourceVersion"`
	Pods                      []deploymentReadbackPod     `json:"pods"`
}

type deploymentObserver interface {
	Observe(context.Context, kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error)
}

// OpenKubernetesReadback serves the installed workload fence through controller observations.
func OpenKubernetesReadback(ctx context.Context, path string) (*http.Server, func(), error) {
	cfg, err := loadKubernetesReadbackConfiguration(path)
	if err != nil {
		return nil, nil, err
	}
	timeout := cfg.Timeout.Value()
	readerURIs, err := cfg.readerURIs()
	if err != nil {
		return nil, nil, err
	}
	server, err := ownerListener(cfg.Listener.Listen, "Kubernetes readback", timeout)
	if err != nil {
		return nil, nil, err
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 || !ownerhttp.ValidPeerURI(leaf.URIs[0].String()) {
		return nil, nil, errors.New("Kubernetes readback requires a dedicated listener identity")
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	peers := make(map[string]bool, len(readerURIs))
	for _, uri := range readerURIs {
		if !ownerhttp.ValidPeerURI(uri) || uri == leaf.URIs[0].String() {
			return nil, nil, errors.New("Kubernetes readback requires distinct reader and listener identities")
		}
		peers[uri] = true
	}
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			len(state.PeerCertificates[0].URIs) != 1 || !peers[state.PeerCertificates[0].URIs[0].String()] ||
			!ownerhttp.MatchesPeerURI(state.PeerCertificates[0], state.PeerCertificates[0].URIs[0].String()) {
			return errors.New("Kubernetes readback requires an installed reader identity")
		}
		return nil
	}
	handler, release, err := cfg.openInstallationFence(ctx)
	if err != nil {
		return nil, nil, err
	}
	server.Handler = handler
	return server, release, nil
}

func loadKubernetesReadbackConfiguration(path string) (deploymentReadbackConfiguration, error) {
	var cfg deploymentReadbackConfiguration
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return cfg, errors.New("could not read trusted Kubernetes readback configuration")
	}
	defer clear(raw)
	if err := decodeStrictJSON(raw, &cfg, "Kubernetes readback configuration"); err != nil {
		return cfg, err
	}
	timeout := cfg.Timeout.Value()
	if cfg.Version != 1 || !jwsv1.ValidID(cfg.InstallationID) || !jwsv1.ValidID(cfg.TargetID) ||
		timeout <= 0 || timeout > 3*time.Second {
		return cfg, errors.New("Kubernetes readback requires version 1, installation, target and a timeout up to 3s")
	}
	if _, err := cfg.observationScope(); err != nil {
		return cfg, errors.New("installed fence readback requires controller observations and their exact placement")
	}
	return cfg, nil
}

func (cfg deploymentReadbackConfiguration) readerURIs() ([]string, error) {
	// The Helm installation pins API, ACL, projection proof and workload guard readers.
	if cfg.Fence == nil || cfg.Listener.CallerURI != "" ||
		len(cfg.Fence.Install.ReaderURIs) == 0 || len(cfg.Fence.Install.ReaderURIs) > 4 {
		return nil, errors.New("installation fence readback requires one to four installed peers with no static workload slot")
	}
	return cfg.Fence.Install.ReaderURIs, nil
}

func (cfg deploymentReadbackConfiguration) openFenceJournal(ctx context.Context) (*workloadfence.PostgresReader, error) {
	database, err := cfg.Fence.Database.Load()
	if err != nil {
		return nil, err
	}
	if database.ConnConfig.User != "iori_workload_fence_reader" || database.ConnConfig.Database != "iori" ||
		len(database.ConnConfig.Fallbacks) != 0 {
		return nil, errors.New("Kubernetes fence readback requires the read-only Iori journal login")
	}
	wal, err := cfg.Fence.WAL.load(cfg.InstallationID)
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, cfg.Timeout.Value())
	defer cancel()
	return workloadfence.OpenPostgresReader(startup, database, wal)
}

func (cfg deploymentReadbackConfiguration) openInstallationFence(ctx context.Context) (http.Handler, func(), error) {
	reader, _, release, err := cfg.openInstallationFenceReader(ctx, true)
	if err != nil {
		return nil, nil, err
	}
	handler, err := effectreadback.NewInstallationOpenWorkloadFenceHandler(cfg.Fence.Install.ReaderURIs, reader, cfg.Timeout.Value())
	if err != nil {
		release()
		return nil, nil, err
	}
	return handler, release, nil
}

func (cfg deploymentReadbackConfiguration) openInstallationFenceReader(ctx context.Context, fenceListener bool,
) (*workloadfence.OpenFenceReader, *workloadObservationClient, func(), error) {
	facts, err := cfg.bindWorkloadObservations(ctx, fenceListener)
	if err != nil {
		return nil, nil, nil, err
	}
	fence := cfg.Fence
	install := fence.Install
	journal, err := cfg.openFenceJournal(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	reader, err := workloadfence.NewInstallationOpenFenceReader(cfg.InstallationID, cfg.TargetID, fence.ControllerID,
		install.ClusterID, install.SystemAccountID, journal, facts.physical)
	if err != nil {
		journal.Close()
		return nil, nil, nil, err
	}
	return reader, facts, journal.Close, nil
}

// observeFixedDeployment reads the exact workload slot with the infrastructure controller's observer.
func observeFixedDeployment(ctx context.Context, scope deploymentReadbackScope, request deploymentReadbackRequest,
	reader deploymentObserver,
) (deploymentReadbackResponse, error) {
	if request.Version != 1 {
		return deploymentReadbackResponse{}, kubeobserve.ErrInvalidRoutedDeploymentQuery
	}
	if request.Scope != scope || !scope.valid() {
		return deploymentReadbackResponse{}, workloadfence.ErrDenied
	}
	if _, err := spec.ParseImage(request.ManifestReference); err != nil ||
		request.Generation < 1 || request.Revision < 1 ||
		request.Replicas < 1 || request.Replicas > math.MaxInt32 ||
		!deploymentReadbackDigest.MatchString(request.LaunchPlanDigest) ||
		!deploymentReadbackDigest.MatchString(request.ProfileDigest) {
		return deploymentReadbackResponse{}, kubeobserve.ErrInvalidRoutedDeploymentQuery
	}
	if err := ctx.Err(); err != nil {
		return deploymentReadbackResponse{}, err
	}
	if reader == nil {
		return deploymentReadbackResponse{}, workloadfence.ErrUnavailable
	}
	got, err := reader.Observe(ctx, kubeobserve.RoutedDeploymentQuery{
		CommandMarker: request.CommandMarker, Replicas: int32(request.Replicas), ManifestReference: request.ManifestReference,
		AllowZeroReady: request.Ordinary,
		Annotations: map[string]string{
			launchadmission.GenerationAnnotation:    strconv.FormatInt(request.Generation, 10),
			launchadmission.RevisionAnnotation:      strconv.FormatInt(request.Revision, 10),
			launchadmission.LaunchPlanAnnotation:    request.LaunchPlanDigest,
			launchadmission.ProfileDigestAnnotation: request.ProfileDigest,
		},
	})
	if ctxErr := ctx.Err(); ctxErr != nil {
		return deploymentReadbackResponse{}, ctxErr
	}
	if errors.Is(err, kubeobserve.ErrInvalidRoutedDeploymentQuery) {
		return deploymentReadbackResponse{}, kubeobserve.ErrInvalidRoutedDeploymentQuery
	}
	if err != nil || got.ClusterID != scope.ClusterID {
		return deploymentReadbackResponse{}, workloadfence.ErrUnavailable
	}
	pods := make([]deploymentReadbackPod, 0, len(got.Cohort))
	for _, pod := range got.Cohort {
		pods = append(pods, deploymentReadbackPod{UID: pod.UID, ResourceVersion: pod.ResourceVersion, Ready: pod.Ready})
	}
	return deploymentReadbackResponse{
		Version: 1, Scope: scope, Ordinary: request.Ordinary, Generation: request.Generation, Revision: request.Revision,
		CommandMarker:     request.CommandMarker,
		ManifestReference: request.ManifestReference, LaunchPlanDigest: request.LaunchPlanDigest, ProfileDigest: request.ProfileDigest,
		ObservedAt: got.ObservedAt.Format(time.RFC3339Nano), NamespaceUID: got.NamespaceUID,
		ServiceAccountUID: got.ServiceAccountUID, DeploymentUID: got.DeploymentUID,
		DeploymentResourceVersion: got.DeploymentResourceVersion, ReplicaSetUID: got.ReplicaSetUID,
		ReplicaSetResourceVersion: got.ReplicaSetResourceVersion, Pods: pods,
	}, nil
}
