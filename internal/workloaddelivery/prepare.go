// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/google/uuid"
	"github.com/gowebpki/jcs"
)

const (
	PreparePath        = "/v1/prepare"
	PrepareWireVersion = 1
	MaxPrepareRequest  = 48 << 10
	MaxPrepareResponse = 64 << 20
	MaxPrepareDuration = 15 * time.Second
)

// PrepareQuery identifies one admitted Pod and its sealed plan. The owner
// selects paths, versions, and keys from the plan it reads independently.
type PrepareQuery struct {
	PodName          string `json:"pod_name"`
	PodUID           string `json:"pod_uid"`
	ProfileID        string `json:"profile_id"`
	LaunchPlanDigest string `json:"launch_plan_digest"`
	MaterialDigest   string `json:"material_digest"`
}

type PrepareRequest struct {
	Version             int          `json:"version"`
	AttemptID           string       `json:"attemptId"`
	Pod                 PrepareQuery `json:"pod"`
	ProfileAssertion    []byte       `json:"profileAssertion"`
	FederationAssertion []byte       `json:"federationAssertion"`
}

func (r PrepareRequest) Valid() bool {
	return r.Version == PrepareWireVersion && jwsv1.ValidJTI(r.AttemptID) && ValidConfigMapName(r.Pod.PodName) &&
		jwsv1.ValidJTI(r.Pod.PodUID) && jwsv1.ValidID(r.Pod.ProfileID) && ValidMaterialDigest(r.Pod.LaunchPlanDigest) &&
		ValidMaterialDigest(r.Pod.MaterialDigest) && len(r.ProfileAssertion) <= 16<<10 && compactJWT.Match(r.ProfileAssertion) &&
		len(r.FederationAssertion) <= 16<<10 && compactJWT.Match(r.FederationAssertion)
}

type PreparedValue struct {
	FileName string `json:"fileName"`
	Version  string `json:"version"`
	Value    string `json:"value"`
}

type PrepareResponse struct {
	Version   int             `json:"version"`
	AttemptID string          `json:"attemptId"`
	Pod       PrepareQuery    `json:"pod"`
	Values    []PreparedValue `json:"values"`
}

// EncodePrepare uses the same closed canonical JSON for both protected legs.
func EncodePrepare(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	defer clear(raw)
	if err != nil {
		return nil, ErrConfig
	}
	return jcs.Transform(raw)
}

// PrepareProtected reads the complete approved batch using the Pod's two
// native assertions and the sealed owner's TLS trust. The owner resolves all
// storage locators and no access token returns to the Pod.
func PrepareProtected(ctx context.Context, config Config, ownerOrigin string, roots *x509.CertPool,
	podName, podUID, materialDigest string, profileAssertion, federationAssertion []byte) ([]Value, error) {
	refs, err := config.references()
	if err != nil || !validTrust(roots) {
		return nil, ErrConfig
	}
	origin, err := ioriclient.NormalizeOrigin(ownerOrigin)
	if err != nil || origin != ownerOrigin || origin == config.KanameOrigin || origin == config.VaultOrigin {
		return nil, ErrConfig
	}
	attempt, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrVault
	}
	request := PrepareRequest{Version: PrepareWireVersion, AttemptID: attempt.String(), Pod: PrepareQuery{
		PodName: podName, PodUID: podUID, ProfileID: config.Scope.ProfileID,
		LaunchPlanDigest: config.Scope.LaunchPlanDigest, MaterialDigest: materialDigest,
	}, ProfileAssertion: profileAssertion, FederationAssertion: federationAssertion}
	if !request.Valid() {
		return nil, ErrConfig
	}
	if len(refs) == 0 {
		return []Value{}, nil
	}
	wire, err := EncodePrepare(request)
	defer clear(wire)
	if err != nil || len(wire) > MaxPrepareRequest {
		return nil, ErrConfig
	}
	ctx, cancel := context.WithTimeout(ctx, MaxPrepareDuration)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+PreparePath, bytes.NewReader(wire))
	if err != nil {
		return nil, ErrConfig
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	client := newHTTPSClient(roots)
	defer client.CloseIdleConnections()
	raw := requestJSON(client, req, MaxPrepareResponse)
	defer clear(raw)
	var response PrepareResponse
	defer func() { clear(response.Values) }()
	if !jwsv1.DecodeCanonical(raw, &response) || response.Version != PrepareWireVersion || response.AttemptID != request.AttemptID ||
		response.Pod != request.Pod || len(response.Values) != len(config.Bindings) || ctx.Err() != nil {
		return nil, ErrVault
	}
	expected := make(map[string]string, len(config.Bindings))
	for _, binding := range config.Bindings {
		expected[binding.FileName] = binding.Version
	}
	values := make([]Value, 0, len(response.Values))
	for _, item := range response.Values {
		version, err := strconv.ParseInt(item.Version, 10, 64)
		if want, ok := expected[item.FileName]; err != nil || !ok || want != item.Version ||
			len(item.Value) > 256<<10 || strings.ContainsRune(item.Value, 0) {
			clear(values)
			return nil, ErrVault
		}
		delete(expected, item.FileName)
		values = append(values, Value{FileName: item.FileName, Version: version, Value: item.Value})
	}
	return values, nil
}
