// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const deploymentReadbackPath = "/v1/kubernetes/deployment:observe"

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
	Version        int                      `json:"version"`
	InstallationID string                   `json:"installationId"`
	TargetID       string                   `json:"targetId"`
	Slot           effectSlot               `json:"slot"`
	Kubernetes     samplerKubernetes        `json:"kubernetes"`
	Timeout        Duration                 `json:"timeout"`
	Listener       workloadReadbackListener `json:"listener"`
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
	DeploymentUID             kubeobserve.UID             `json:"deploymentUid"`
	DeploymentResourceVersion kubeobserve.ResourceVersion `json:"deploymentResourceVersion"`
	ReplicaSetUID             kubeobserve.UID             `json:"replicaSetUid"`
	ReplicaSetResourceVersion kubeobserve.ResourceVersion `json:"replicaSetResourceVersion"`
	Pods                      []deploymentReadbackPod     `json:"pods"`
}

type deploymentObserver interface {
	Observe(context.Context, kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error)
}

// OpenKubernetesReadback serves read-only observations for one installed
// Deployment slot. It has neither Kubernetes writer nor effect journal access.
func OpenKubernetesReadback(_ context.Context, path string) (*http.Server, func(), error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted Kubernetes readback configuration")
	}
	defer clear(raw)
	var cfg deploymentReadbackConfiguration
	if err := decodeStrictJSON(raw, &cfg, "Kubernetes readback configuration"); err != nil {
		return nil, nil, err
	}
	slot := cfg.Slot
	timeout := cfg.Timeout.Value()
	scope := deploymentReadbackScope{
		InstallationID: cfg.InstallationID, TargetID: cfg.TargetID, AccountID: slot.AccountID,
		ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID,
		ComponentID: slot.ComponentID, ClusterID: slot.ClusterID,
	}
	if cfg.Version != 1 || !scope.valid() || timeout <= 0 || timeout > 3*time.Second ||
		!validMaterialPath(cfg.Kubernetes.TokenFile) || !ownerhttp.ValidPeerURI(cfg.Listener.CallerURI) {
		return nil, nil, errors.New("Kubernetes readback requires version 1, an exact slot and peer, a token file and a timeout up to 3s")
	}
	server, err := ownerListener(cfg.Listener.Listen, "Kubernetes readback", timeout)
	if err != nil {
		return nil, nil, err
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 || !ownerhttp.ValidPeerURI(leaf.URIs[0].String()) || leaf.URIs[0].String() == cfg.Listener.CallerURI {
		return nil, nil, errors.New("Kubernetes readback requires a dedicated listener identity")
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			!ownerhttp.MatchesPeerURI(state.PeerCertificates[0], cfg.Listener.CallerURI) {
			return errors.New("Kubernetes readback requires the installed API identity")
		}
		return nil
	}
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, nil, err
	}
	reader, err := kubeobserve.NewRoutedDeploymentReader(kubeobserve.RoutedDeploymentConfig{
		ClusterID: slot.ClusterID, ContainerName: "app",
		PodProvenanceConfig: kubeobserve.PodProvenanceConfig{
			Config: kubeobserve.Config{
				Origin: cfg.Kubernetes.Origin, RootCAs: roots, Namespace: slot.AccountID,
				MatchLabels: slot.SelectorLabels, Credentials: effectTokenFile(cfg.Kubernetes.TokenFile, true), Timeout: timeout,
			},
			NamespaceUID: kubeobserve.UID(slot.NamespaceUID),
			Deployment: &kubeobserve.DeploymentProvenancePin{
				Name: slot.DeploymentName, UID: kubeobserve.UID(slot.DeploymentUID),
				ServiceAccountName: slot.ApplicationID, ServiceAccountUID: kubeobserve.UID(slot.ServiceAccountUID),
			},
		},
	})
	if err != nil {
		return nil, nil, err
	}
	server.Handler = deploymentReadbackHandler(scope, cfg.Listener.CallerURI, reader)
	return server, reader.CloseIdleConnections, nil
}

func deploymentReadbackHandler(scope deploymentReadbackScope, peerURI string, reader deploymentObserver) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.EscapedPath() != deploymentReadbackPath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Opaque != "" {
			http.NotFound(w, r)
			return
		}
		if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
			!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], peerURI) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			http.Error(w, "expected JSON", http.StatusUnsupportedMediaType)
			return
		}
		var request deploymentReadbackRequest
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		if err != nil || decodeStrictJSON(raw, &request, "deployment readback request") != nil || request.Version != 1 {
			http.Error(w, "invalid deployment readback request", http.StatusBadRequest)
			return
		}
		if request.Scope != scope {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if _, err := spec.ParseImage(request.ManifestReference); err != nil ||
			request.Generation < 1 || request.Revision < 1 ||
			request.Replicas < 1 || request.Replicas > math.MaxInt32 ||
			!deploymentReadbackDigest.MatchString(request.LaunchPlanDigest) ||
			!deploymentReadbackDigest.MatchString(request.ProfileDigest) {
			http.Error(w, "invalid deployment readback query", http.StatusBadRequest)
			return
		}
		got, err := reader.Observe(r.Context(), kubeobserve.RoutedDeploymentQuery{
			CommandMarker: request.CommandMarker, Replicas: int32(request.Replicas), ManifestReference: request.ManifestReference,
			AllowZeroReady: request.Ordinary,
			Annotations: map[string]string{
				launchadmission.GenerationAnnotation:    strconv.FormatInt(request.Generation, 10),
				launchadmission.RevisionAnnotation:      strconv.FormatInt(request.Revision, 10),
				launchadmission.LaunchPlanAnnotation:    request.LaunchPlanDigest,
				launchadmission.ProfileDigestAnnotation: request.ProfileDigest,
			},
		})
		if errors.Is(err, kubeobserve.ErrInvalidRoutedDeploymentQuery) {
			http.Error(w, "invalid deployment readback query", http.StatusBadRequest)
			return
		}
		if err != nil || got.ClusterID != scope.ClusterID || r.Context().Err() != nil {
			http.Error(w, "Kubernetes deployment observation unavailable", http.StatusServiceUnavailable)
			return
		}
		pods := make([]deploymentReadbackPod, 0, len(got.Cohort))
		for _, pod := range got.Cohort {
			pods = append(pods, deploymentReadbackPod{UID: pod.UID, ResourceVersion: pod.ResourceVersion, Ready: pod.Ready})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(deploymentReadbackResponse{
			Version: 1, Scope: scope, Ordinary: request.Ordinary, Generation: request.Generation, Revision: request.Revision,
			CommandMarker:     request.CommandMarker,
			ManifestReference: request.ManifestReference, LaunchPlanDigest: request.LaunchPlanDigest, ProfileDigest: request.ProfileDigest,
			ObservedAt: got.ObservedAt.Format(time.RFC3339Nano), NamespaceUID: got.NamespaceUID, DeploymentUID: got.DeploymentUID,
			DeploymentResourceVersion: got.DeploymentResourceVersion, ReplicaSetUID: got.ReplicaSetUID,
			ReplicaSetResourceVersion: got.ReplicaSetResourceVersion, Pods: pods,
		})
	})
}
