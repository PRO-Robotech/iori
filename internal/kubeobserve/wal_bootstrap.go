// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

// ClosedWALBootstrap is a receipt for the first, closed release record. The
// runtime owner must separately enroll its UID before it evaluates admission.
type ClosedWALBootstrap struct {
	Namespace       string               `json:"namespace"`
	Name            string               `json:"name"`
	InstallationID  string               `json:"installationId"`
	Profile         walauthority.Profile `json:"profile,omitempty"`
	UID             string               `json:"uid"`
	ResourceVersion ResourceVersion      `json:"resourceVersion"`
	Generation      string               `json:"generation"`
	Active          bool                 `json:"active"`
}

var walBootstrapInstallationID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// VerifyInitialClosedWALAdmission polls only while the named resource is being
// created. It makes a fresh read through the given Kubernetes API origin and
// has no authority to create or update the admission.
func VerifyInitialClosedWALAdmission(ctx context.Context, config WALAdmissionConfig) (ClosedWALBootstrap, error) {
	return verifyInitialClosedWALAdmission(ctx, config, "")
}

func verifyInitialClosedWALAdmission(ctx context.Context, config WALAdmissionConfig, templateIdentity string) (ClosedWALBootstrap, error) {
	if !nameform.OK(config.Namespace) || !dnsSubdomain(config.Name) ||
		!walBootstrapInstallationID.MatchString(config.InstallationID) || !config.Profile.Valid() {
		return ClosedWALBootstrap{}, ErrInvalidConfig
	}
	endpoint, client, err := newPinnedKubernetesClient(config.Origin, config.RootCAs, config.Credentials, config.Timeout)
	if err != nil {
		return ClosedWALBootstrap{}, err
	}
	if address, err := netip.ParseAddr(endpoint.Hostname()); err != nil || address.Zone() != "" || address.IsUnspecified() {
		return ClosedWALBootstrap{}, ErrInvalidConfig
	}
	defer client.CloseIdleConnections()
	endpoint.Path = "/apis/" + walAdmissionGroupVersion + "/namespaces/" + config.Namespace + "/waladmissions/" + config.Name
	ctx, cancel := context.WithTimeout(ctx, config.Timeout)
	defer cancel()
	for {
		credential, err := readCredential(ctx, config.Credentials)
		if err != nil {
			return ClosedWALBootstrap{}, err
		}
		raw, status, err := readKubernetesJSON(ctx, client, endpoint, credential, maxWALAdmissionBytes)
		if status == http.StatusNotFound {
			select {
			case <-ctx.Done():
				return ClosedWALBootstrap{}, unavailable(ctx)
			case <-time.After(250 * time.Millisecond):
				continue
			}
		}
		if err != nil {
			return ClosedWALBootstrap{}, err
		}
		receipt, err := closedWALBootstrapReceipt(raw, config)
		if err != nil || templateIdentity == "" {
			return receipt, err
		}
		pinned := config
		pinned.UID = receipt.UID
		state, err := readWALGenesisState(raw, pinned)
		if err != nil || !kindHelmGenesisObject(state.labels, state.annotations, config.Namespace, templateIdentity) {
			return ClosedWALBootstrap{}, ErrInvalidResponse
		}
		return receipt, nil
	}
}

func closedWALBootstrapReceipt(raw []byte, config WALAdmissionConfig) (ClosedWALBootstrap, error) {
	var apiVersion, kind string
	var metadata, spec json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"apiVersion": &apiVersion, "kind": &kind, "metadata": &metadata, "spec": &spec,
	}) != nil || apiVersion != walAdmissionGroupVersion || kind != walAdmissionKind {
		return ClosedWALBootstrap{}, ErrInvalidResponse
	}
	var receipt ClosedWALBootstrap
	var metadataGeneration uint64
	var deletionTimestamp *time.Time
	if readObject(metadata, map[string]any{
		"name": &receipt.Name, "namespace": &receipt.Namespace, "uid": &receipt.UID, "resourceVersion": &receipt.ResourceVersion,
		"generation": &metadataGeneration, "deletionTimestamp": &deletionTimestamp,
	}) != nil || receipt.Name != config.Name || receipt.Namespace != config.Namespace || !validVersion(receipt.ResourceVersion) ||
		metadataGeneration != 1 || deletionTimestamp != nil || (config.UID != "" && receipt.UID != config.UID) {
		return ClosedWALBootstrap{}, ErrInvalidResponse
	}
	uid, err := uuid.Parse(receipt.UID)
	if err != nil || uid == uuid.Nil || uid.String() != receipt.UID {
		return ClosedWALBootstrap{}, ErrInvalidResponse
	}
	admission, valid := walauthority.DecodeAdmissionRecordForProfile(spec, config.InstallationID, config.Profile)
	if !valid || admission.Active || admission.Generation != 0 {
		return ClosedWALBootstrap{}, ErrInvalidResponse
	}
	receipt.InstallationID = admission.InstallationID
	receipt.Profile = admission.Profile
	receipt.Generation = "0"
	return receipt, nil
}
