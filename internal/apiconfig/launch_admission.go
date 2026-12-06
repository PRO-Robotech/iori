// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type launchAdmissionConfiguration struct {
	Version         int                              `json:"version"`
	Listen          ControllerListener               `json:"listen"`
	CallerURI       string                           `json:"callerUri"`
	Namespaces      []string                         `json:"namespaces"`
	CarrierImage    string                           `json:"carrierImage"`
	VaultAgentImage string                           `json:"vaultAgentImage"`
	DirectApprovals []launchadmission.DirectApproval `json:"directApprovals,omitempty"`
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
	admission, err := launchadmission.New(launchadmission.Config{
		Namespaces: cfg.Namespaces, CarrierImage: cfg.CarrierImage, VaultAgentImage: cfg.VaultAgentImage,
		DirectApprovals: cfg.DirectApprovals,
	})
	if err != nil {
		return nil, err
	}
	server, err := ownerListener(cfg.Listen, "launcher admission", 3*time.Second)
	if err != nil {
		return nil, err
	}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
			!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], cfg.CallerURI) {
			http.Error(w, "kube-apiserver peer required", http.StatusForbidden)
			return
		}
		admission.ServeHTTP(w, r)
	})
	return server, nil
}
