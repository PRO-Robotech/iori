// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type launchAdmissionConfiguration struct {
	Version             int                              `json:"version"`
	Listen              ControllerListener               `json:"listen"`
	CallerURI           string                           `json:"callerUri"`
	Namespaces          []string                         `json:"namespaces"`
	CarrierImage        string                           `json:"carrierImage"`
	VaultAgentImage     string                           `json:"vaultAgentImage"`
	DirectApprovals     []launchadmission.DirectApproval `json:"directApprovals,omitempty"`
	JobPodRegistrations []launchJobPodRegistration       `json:"jobPodRegistrations,omitempty"`
}

type launchJobPodRegistration struct {
	Namespace  string    `json:"namespace"`
	JobName    string    `json:"jobName"`
	Connection ReadOwner `json:"connection"`
}

type launchJobKey struct{ namespace, name string }

type launchJobPodRoutes map[launchJobKey]*jobeffectapi.JobPodRegistrationClient

func (routes launchJobPodRoutes) RegisterJobPod(ctx context.Context, candidate launchadmission.JobPodRegistration) error {
	client := routes[launchJobKey{candidate.Namespace, candidate.JobName}]
	if client == nil {
		return errors.New("Job Pod has no installed registration owner")
	}
	return client.RegisterJobPod(ctx, candidate)
}

func (cfg launchAdmissionConfiguration) jobPodRegistrar(server *http.Server) (launchadmission.JobPodRegistrar, error) {
	if cfg.JobPodRegistrations == nil {
		return nil, nil
	}
	if len(cfg.JobPodRegistrations) == 0 || cfg.VaultAgentImage != "" {
		return nil, errors.New("Job Pod registration requires a complete direct-only owner map")
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 {
		return nil, errors.New("Job Pod registration requires an exact launcher listener URI")
	}
	listenerPeer := leaf.URIs[0].String()
	if !ownerhttp.ValidPeerURI(listenerPeer) || !ownerhttp.MatchesPeerURI(leaf, listenerPeer) || listenerPeer == cfg.CallerURI {
		return nil, errors.New("Job Pod registration requires a separate launcher listener identity")
	}
	expected := make(map[launchJobKey]struct{})
	for _, approval := range cfg.DirectApprovals {
		if approval.Job != nil {
			expected[launchJobKey{approval.Namespace, approval.Job.Name}] = struct{}{}
		}
	}
	if len(expected) != len(cfg.JobPodRegistrations) {
		return nil, errors.New("Job Pod registration requires one owner for every approved Job")
	}
	routes := make(launchJobPodRoutes, len(expected))
	for _, route := range cfg.JobPodRegistrations {
		key := launchJobKey{route.Namespace, route.JobName}
		if _, ok := expected[key]; !ok || routes[key] != nil {
			return nil, errors.New("Job Pod registration owner names an unapproved or duplicate Job")
		}
		serverPeer := route.Connection.PeerURI
		if serverPeer == cfg.CallerURI || serverPeer == listenerPeer {
			return nil, errors.New("Job Pod registration requires a separate owner identity")
		}
		trust, err := loadWorkloadOwnerTransport(route.Connection, 2*time.Second, cfg.CallerURI, listenerPeer, serverPeer)
		if err != nil {
			return nil, err
		}
		routes[key], err = jobeffectapi.NewJobPodRegistrationClient(trust)
		if err != nil {
			return nil, err
		}
	}
	return routes, nil
}

// OpenLaunchAdmission loads the external platform webhook and authenticates the
// installed kube-apiserver peer before passing it an AdmissionReview.
func OpenLaunchAdmission(path string) (*http.Server, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, errors.New("could not read trusted launcher admission configuration")
	}
	defer clear(raw)

	var cfg launchAdmissionConfiguration
	if err := decodeStrictJSON(raw, &cfg, "launcher admission configuration"); err != nil {
		return nil, err
	}
	if cfg.Version != 1 || !ownerhttp.ValidPeerURI(cfg.CallerURI) {
		return nil, errors.New("launcher admission requires version 1 and an exact kube-apiserver peer URI")
	}
	server, err := ownerListener(cfg.Listen, "launcher admission", 3*time.Second)
	if err != nil {
		return nil, err
	}
	registrar, err := cfg.jobPodRegistrar(server)
	if err != nil {
		return nil, err
	}
	admission, err := launchadmission.New(launchadmission.Config{
		Namespaces: cfg.Namespaces, CarrierImage: cfg.CarrierImage, VaultAgentImage: cfg.VaultAgentImage,
		DirectApprovals: cfg.DirectApprovals, JobPodRegistrar: registrar,
	})
	if err != nil {
		return nil, err
	}
	server.Handler = kubeAPIServerAdmission(cfg.CallerURI, admission)
	return server, nil
}

func kubeAPIServerAdmission(callerURI string, handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
			!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], callerURI) {
			http.Error(w, "kube-apiserver peer required", http.StatusForbidden)
			return
		}
		handler.ServeHTTP(w, r)
	})
}
