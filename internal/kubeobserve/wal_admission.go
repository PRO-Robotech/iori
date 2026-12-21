// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	walAdmissionGroupVersion = "iori.pro-robotech.io/v1alpha1"
	walAdmissionKind         = "WALAdmission"
	maxWALAdmissionBytes     = 128 << 10
)

// WALAdmissionConfig pins one pre-created WALAdmission object. A replacement
// object requires an explicitly updated UID in the owner's configuration.
type WALAdmissionConfig struct {
	Origin         string
	RootCAs        *x509.CertPool
	Namespace      string
	Name           string
	UID            string
	InstallationID string
	Profile        walauthority.Profile
	Credentials    CredentialProvider
	Timeout        time.Duration
}

type WALAdmissionReader struct {
	config   WALAdmissionConfig
	endpoint url.URL
	client   *http.Client
}

var _ walauthority.AdmissionReader = (*WALAdmissionReader)(nil)

func NewWALAdmissionReader(config WALAdmissionConfig) (*WALAdmissionReader, error) {
	uid, err := uuid.Parse(config.UID)
	if err != nil || uid == uuid.Nil || uid.String() != config.UID ||
		!nameform.OK(config.Namespace) || len(config.Namespace) > 63 ||
		!dnsName.MatchString(config.Name) || len(config.Name) > 253 || config.InstallationID == "" || !config.Profile.Valid() {
		return nil, ErrInvalidConfig
	}
	endpoint, client, err := newPinnedKubernetesClient(config.Origin, config.RootCAs, config.Credentials, config.Timeout)
	if err != nil {
		return nil, err
	}
	// Concurrent WAL proofs each fan out to the cluster and both pods.
	// Keep their idle TLS connections within the existing active limit.
	// Every observation still issues a new authenticated GET.
	transport := client.Transport.(*http.Transport)
	transport.MaxIdleConnsPerHost = transport.MaxConnsPerHost
	endpoint.Path = "/apis/" + walAdmissionGroupVersion + "/namespaces/" + config.Namespace + "/waladmissions/" + config.Name
	return &WALAdmissionReader{config: config, endpoint: endpoint, client: client}, nil
}

func (r *WALAdmissionReader) Close() error {
	r.client.CloseIdleConnections()
	return nil
}

func (r *WALAdmissionReader) CurrentAdmission(ctx context.Context, installationID string) (walauthority.Admission, error) {
	if installationID != r.config.InstallationID {
		return walauthority.Admission{}, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.config.Credentials)
	if err != nil {
		return walauthority.Admission{}, err
	}
	// The default single-object GET asks for the most recent resource state.
	raw, _, err := readKubernetesJSON(ctx, r.client, r.endpoint, credential, maxWALAdmissionBytes)
	if err != nil {
		return walauthority.Admission{}, err
	}
	var object struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Namespace         string     `json:"namespace"`
			Name              string     `json:"name"`
			UID               string     `json:"uid"`
			ResourceVersion   string     `json:"resourceVersion"`
			Generation        uint64     `json:"generation"`
			DeletionTimestamp *time.Time `json:"deletionTimestamp"`
		} `json:"metadata"`
		Spec json.RawMessage `json:"spec"`
	}
	if json.Unmarshal(raw, &object) != nil || object.APIVersion != walAdmissionGroupVersion || object.Kind != walAdmissionKind ||
		object.Metadata.Namespace != r.config.Namespace || object.Metadata.Name != r.config.Name ||
		object.Metadata.UID != r.config.UID || object.Metadata.DeletionTimestamp != nil ||
		object.Metadata.ResourceVersion == "" || object.Metadata.Generation == 0 {
		return walauthority.Admission{}, ErrInvalidResponse
	}
	admission, valid := walauthority.DecodeAdmissionRecordForProfile(object.Spec, installationID, r.config.Profile)
	if !valid {
		return walauthority.Admission{}, ErrInvalidResponse
	}
	// generation tracks spec updates. resourceVersion is opaque, used by
	// writers for compare-and-swap, and must never be parsed as a counter.
	admission.Revision = object.Metadata.Generation
	return admission, nil
}
