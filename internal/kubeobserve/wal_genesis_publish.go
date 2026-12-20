// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/gowebpki/jcs"
)

var publishedGenesisIntake = regexp.MustCompile(`^[a-f0-9]{64}$`)

type walGenesisResource struct {
	APIVersion string          `json:"apiVersion"`
	Kind       string          `json:"kind"`
	Metadata   json.RawMessage `json:"metadata"`
	Spec       json.RawMessage `json:"spec"`
}

type walGenesisState struct {
	object      walGenesisResource
	version     ResourceVersion
	generation  uint64
	admission   walauthority.Admission
	labels      map[string]string
	annotations map[string]string
}

// VerifyPublishedKindWALGenesis recognizes the committed Kind publication by
// its pinned closed-record identity and the intake recorded in the same CAS.
// It reads only the named admission and never spends or repeats the opening.
func VerifyPublishedKindWALGenesis(ctx context.Context, cfg WALAdmissionConfig, expected ClosedWALBootstrap,
	intakeIdentity string,
) (ResourceVersion, error) {
	current, err := readPublishedKindWALGenesis(ctx, cfg, expected, intakeIdentity)
	return current.version, err
}

func readPublishedKindWALGenesis(ctx context.Context, cfg WALAdmissionConfig, expected ClosedWALBootstrap,
	intakeIdentity string,
) (walGenesisState, error) {
	if ctx == nil || cfg.Profile != walauthority.ProfileKindSingleNode || expected.Profile != cfg.Profile ||
		expected.Namespace != cfg.Namespace || expected.Name != cfg.Name || expected.UID != cfg.UID ||
		expected.InstallationID != cfg.InstallationID || expected.Active || expected.Generation != "0" ||
		!validVersion(expected.ResourceVersion) || !publishedGenesisIntake.MatchString(intakeIdentity) {
		return walGenesisState{}, ErrInvalidConfig
	}
	reader, err := NewWALAdmissionReader(cfg)
	if err != nil {
		return walGenesisState{}, err
	}
	defer reader.Close()
	if address, err := netip.ParseAddr(reader.endpoint.Hostname()); err != nil || address.Zone() != "" || address.IsUnspecified() {
		return walGenesisState{}, ErrInvalidConfig
	}

	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	credential, err := readCredential(ctx, cfg.Credentials)
	if err != nil {
		return walGenesisState{}, err
	}
	raw, _, err := readKubernetesJSON(ctx, reader.client, reader.endpoint, credential, maxWALAdmissionBytes)
	if err != nil {
		return walGenesisState{}, err
	}
	current, err := readWALGenesisState(raw, cfg)
	if err != nil {
		return walGenesisState{}, err
	}
	// A real withdrawal retains the installation, admission UID and immutable
	// intake. Never infer withdrawal from an I/O failure or a replacement.
	if current.generation == 3 && current.version != expected.ResourceVersion &&
		!current.admission.Active && current.admission.Generation == 1 && current.admission.GenesisIntakeIdentity == intakeIdentity {
		return walGenesisState{}, ErrKindWALWithdrawn
	}
	if current.generation != 2 || current.version == expected.ResourceVersion ||
		!current.admission.Active || current.admission.Generation != 1 || current.admission.GenesisIntakeIdentity != intakeIdentity {
		return walGenesisState{}, ErrUnavailable
	}
	return current, nil
}

// PublishInitialWALAdmission compares and swaps the pinned, closed generation
// zero to an already authorized generation one. The caller must hold the
// consumed genesis proof and supply the dedicated publisher credential. Any
// error leaves publication unconfirmed. The transport sends at most one PUT.
func PublishInitialWALAdmission(ctx context.Context, cfg WALAdmissionConfig, expected ClosedWALBootstrap,
	candidate walauthority.Admission,
) (ResourceVersion, error) {
	return publishInitialWALAdmission(ctx, cfg, expected, candidate, "", nil)
}

func publishInitialWALAdmission(ctx context.Context, cfg WALAdmissionConfig, expected ClosedWALBootstrap,
	candidate walauthority.Admission, templateIdentity string, placement *KindWALPlacement,
) (ResourceVersion, error) {
	if ctx == nil || !walBootstrapInstallationID.MatchString(cfg.InstallationID) ||
		expected.Namespace != cfg.Namespace || expected.Name != cfg.Name || expected.UID != cfg.UID ||
		expected.InstallationID != cfg.InstallationID || !cfg.Profile.Matches(expected.Profile) ||
		expected.Active || expected.Generation != "0" || !validVersion(expected.ResourceVersion) ||
		candidate.InstallationID != cfg.InstallationID || !cfg.Profile.Matches(candidate.Profile) {
		return "", ErrInvalidConfig
	}
	writer, err := NewWALAdmissionReader(cfg)
	if err != nil {
		return "", err
	}
	defer writer.Close()
	if address, err := netip.ParseAddr(writer.endpoint.Hostname()); err != nil || address.Zone() != "" || address.IsUnspecified() {
		return "", ErrInvalidConfig
	}

	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	credential, err := readCredential(ctx, cfg.Credentials)
	if err != nil {
		return "", err
	}
	raw, _, err := readKubernetesJSON(ctx, writer.client, writer.endpoint, credential, maxWALAdmissionBytes)
	if err != nil {
		return "", err
	}
	current, err := readWALGenesisState(raw, cfg)
	if err != nil {
		return "", err
	}
	if current.generation != 1 || current.version != expected.ResourceVersion ||
		current.admission.Active || current.admission.Generation != 0 {
		return "", ErrUnavailable
	}
	// Kubernetes requires exact preservation of profile presence. The
	// legacy production spec omits the profile even when explicitly trusted.
	candidate.Profile = current.admission.Profile
	spec, err := walauthority.EncodeInitialAdmissionRecord(candidate)
	if err != nil {
		return "", ErrInvalidConfig
	}
	replacement := current.object
	replacement.Spec = spec
	expectedAnnotations := current.annotations
	if placement != nil {
		if !kindHelmGenesisObject(current.labels, current.annotations, cfg.Namespace, templateIdentity) ||
			current.annotations[kindWALPlacementAnnotation] != "" || current.annotations[kindWALAdmissionUIDAnnotation] != "" ||
			!placement.valid(candidate, cfg.Namespace) {
			return "", ErrInvalidResponse
		}
		rawPlacement, err := json.Marshal(placement)
		if err != nil {
			return "", ErrInvalidResponse
		}
		expectedAnnotations = maps.Clone(current.annotations)
		expectedAnnotations[kindWALPlacementAnnotation] = string(rawPlacement)
		expectedAnnotations[kindWALAdmissionUIDAnnotation] = cfg.UID
		var metadata map[string]json.RawMessage
		if json.Unmarshal(replacement.Metadata, &metadata) != nil {
			return "", ErrInvalidResponse
		}
		metadata["annotations"], err = json.Marshal(expectedAnnotations)
		if err != nil {
			return "", ErrInvalidResponse
		}
		replacement.Metadata, err = json.Marshal(metadata)
		if err != nil {
			return "", ErrInvalidResponse
		}
	}
	body, err := json.Marshal(replacement)
	if err != nil || len(body) > maxWALAdmissionBytes {
		return "", ErrInvalidResponse
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, writer.endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return "", ErrInvalidConfig
	}
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Authorization", "Bearer "+credential)
	// Do not reuse the GET's connection or offer a replayable request body.
	writer.client.CloseIdleConnections()
	if ctx.Err() != nil {
		return "", unavailable(ctx)
	}
	resp, err := writer.client.Do(req)
	if err != nil {
		return "", unavailable(ctx)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", ErrUnavailable
	}
	if !kubernetesJSONContent(resp) {
		return "", ErrInvalidResponse
	}
	if resp.ContentLength > maxWALAdmissionBytes {
		return "", ErrLimit
	}
	raw, err = io.ReadAll(io.LimitReader(resp.Body, maxWALAdmissionBytes+1))
	if err != nil || ctx.Err() != nil {
		return "", unavailable(ctx)
	}
	if len(raw) > maxWALAdmissionBytes {
		return "", ErrLimit
	}
	written, err := readWALGenesisState(raw, cfg)
	if err != nil || written.version == current.version || written.generation != 2 || written.admission != candidate ||
		!maps.Equal(written.labels, current.labels) || !maps.Equal(written.annotations, expectedAnnotations) {
		return "", ErrInvalidResponse
	}
	if ctx.Err() != nil {
		return "", unavailable(ctx)
	}
	return written.version, nil
}

func readWALGenesisState(raw []byte, cfg WALAdmissionConfig) (walGenesisState, error) {
	var state walGenesisState
	if !utf8.Valid(raw) {
		return walGenesisState{}, ErrInvalidResponse
	}
	// Check duplicate members even in Kubernetes-managed metadata. Send the
	// original metadata bytes so server fields and opaque values are retained.
	if _, err := jcs.Transform(raw); err != nil {
		return walGenesisState{}, ErrInvalidResponse
	}
	object := &state.object
	if readObject(raw, map[string]any{
		"apiVersion": &object.APIVersion, "kind": &object.Kind, "metadata": &object.Metadata, "spec": &object.Spec,
	}) != nil || object.APIVersion != walAdmissionGroupVersion || object.Kind != walAdmissionKind {
		return walGenesisState{}, ErrInvalidResponse
	}
	var namespace, name, uid string
	var deletionTimestamp *time.Time
	if readObject(object.Metadata, map[string]any{
		"namespace": &namespace, "name": &name, "uid": &uid, "resourceVersion": &state.version, "generation": &state.generation,
		"deletionTimestamp": &deletionTimestamp, "labels": &state.labels, "annotations": &state.annotations,
	}) != nil || namespace != cfg.Namespace || name != cfg.Name || uid != cfg.UID ||
		!validVersion(state.version) || deletionTimestamp != nil {
		return walGenesisState{}, ErrInvalidResponse
	}
	admission, valid := walauthority.DecodeAdmissionRecordForProfile(object.Spec, cfg.InstallationID, cfg.Profile)
	if !valid {
		return walGenesisState{}, ErrInvalidResponse
	}
	state.admission = admission
	return state, nil
}
