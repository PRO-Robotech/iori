// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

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

	// Native Deployment Prepare covers two approvals, two TokenReviews,
	// resolution and, for nonempty plans, exchange and protected reads.
	// Each approval, credential and signed read retains its own shorter bound.
	MaxDeploymentPrepareDuration = 3 * MaxPrepareDuration

	DurableJobPrepareVersion    = 1
	DurableJobPrepareAnnotation = "iori.pro-robotech.io/job-prepare"
	DurableJobPrepareProfile    = "v1"
	DurableJobPrepareArg        = "--durable-job-prepare-v1"

	// PrepareMarkerFileName is reserved by the leading dot, which is outside
	// the approved delivery binding filename grammar.
	PrepareMarkerFileName = ".iori-prepare.json"
	MaxPrepareMarkerBytes = 1 << 10
)

// PrepareTrace correlates successful owner and init timings without logging
// a reusable receipt, Pod locator, plan digest or either projected token.
func PrepareTrace(attemptID string) string {
	sum := sha256.Sum256([]byte("iori-prepare-trace-v1\x00" + attemptID))
	return hex.EncodeToString(sum[:12])
}

// PrepareQuery identifies one admitted Pod and its sealed plan. The owner
// selects paths, versions, and keys from the plan it reads independently.
type PrepareQuery struct {
	PodName          string `json:"pod_name"`
	PodUID           string `json:"pod_uid"`
	ProfileID        string `json:"profile_id"`
	LaunchPlanDigest string `json:"launch_plan_digest"`
	MaterialDigest   string `json:"material_digest"`
}

func (p PrepareQuery) valid() bool {
	return ValidConfigMapName(p.PodName) && jwsv1.ValidJTI(p.PodUID) && jwsv1.ValidID(p.ProfileID) &&
		ValidMaterialDigest(p.LaunchPlanDigest) && ValidMaterialDigest(p.MaterialDigest)
}

type PrepareRequest struct {
	Version             int          `json:"version"`
	AttemptID           string       `json:"attemptId"`
	Pod                 PrepareQuery `json:"pod"`
	ProfileAssertion    []byte       `json:"profileAssertion"`
	FederationAssertion []byte       `json:"federationAssertion"`
	JobPrepareVersion   int          `json:"jobPrepareVersion,omitempty"`
}

func (r PrepareRequest) Valid() bool {
	return r.Version == PrepareWireVersion && jwsv1.ValidJTI(r.AttemptID) && r.Pod.valid() &&
		(r.JobPrepareVersion == 0 || r.JobPrepareVersion == DurableJobPrepareVersion) &&
		len(r.ProfileAssertion) <= 16<<10 && compactJWT.Match(r.ProfileAssertion) &&
		len(r.FederationAssertion) <= 16<<10 && compactJWT.Match(r.FederationAssertion)
}

type PreparedValue struct {
	FileName string `json:"fileName"`
	Version  string `json:"version"`
	Value    string `json:"value"`
}

type PrepareResponse struct {
	Version            int                        `json:"version"`
	AttemptID          string                     `json:"attemptId"`
	Pod                PrepareQuery               `json:"pod"`
	Values             []PreparedValue            `json:"values"`
	JobAcknowledgement *JobPrepareAcknowledgement `json:"jobAcknowledgement,omitempty"`
}

// JobPrepareAcknowledgement binds the confirmed issuance receipt to the exact
// scope, Pod and attempt authenticated by the delivery owner.
type JobPrepareAcknowledgement struct {
	Version       int    `json:"version"`
	ReceiptDigest string `json:"receiptDigest"`
	BindingDigest string `json:"bindingDigest"`
}

func NewJobPrepareAcknowledgement(scope Scope, pod PrepareQuery, attemptID, receiptDigest string) (*JobPrepareAcknowledgement, error) {
	if !scope.Valid() || !pod.valid() || scope.ProfileID != pod.ProfileID || scope.LaunchPlanDigest != pod.LaunchPlanDigest ||
		!jwsv1.ValidJTI(attemptID) || !ValidMaterialDigest(receiptDigest) {
		return nil, ErrConfig
	}
	payload, err := EncodePrepare(struct {
		Scope         Scope        `json:"scope"`
		Pod           PrepareQuery `json:"pod"`
		AttemptID     string       `json:"attemptId"`
		ReceiptDigest string       `json:"receiptDigest"`
	}{Scope: scope, Pod: pod, AttemptID: attemptID, ReceiptDigest: receiptDigest})
	if err != nil {
		return nil, ErrConfig
	}
	return &JobPrepareAcknowledgement{
		Version: DurableJobPrepareVersion, ReceiptDigest: receiptDigest,
		BindingDigest: digestMaterial("iori-durable-job-prepare/v1\x00", payload),
	}, nil
}

func (a *JobPrepareAcknowledgement) Matches(scope Scope, pod PrepareQuery, attemptID string) bool {
	if a == nil {
		return false
	}
	expected, err := NewJobPrepareAcknowledgement(scope, pod, attemptID, a.ReceiptDigest)
	return err == nil && *a == *expected
}

// PrepareMarker binds a batch to its authenticated Prepare response. The
// digests identify the approved plan and configuration material. The marker
// carries no value data and does not attest to application execution. A
// protected Job includes the exact digest acknowledged by the delivery owner.
type PrepareMarker struct {
	Version       int          `json:"version"`
	AttemptID     string       `json:"attemptId"`
	Pod           PrepareQuery `json:"pod"`
	ReceiptDigest string       `json:"receiptDigest,omitempty"`
}

func (m PrepareMarker) valid() bool {
	return m.Version == PrepareWireVersion && jwsv1.ValidJTI(m.AttemptID) && m.Pod.valid() &&
		(m.ReceiptDigest == "" || ValidMaterialDigest(m.ReceiptDigest))
}

func EncodePrepareMarker(marker PrepareMarker) ([]byte, error) {
	if !marker.valid() {
		return nil, ErrConfig
	}
	raw, err := EncodePrepare(marker)
	if err != nil || len(raw) > MaxPrepareMarkerBytes {
		return nil, ErrConfig
	}
	return raw, nil
}

func DecodePrepareMarker(raw []byte) (PrepareMarker, error) {
	var marker PrepareMarker
	if len(raw) > MaxPrepareMarkerBytes || !jwsv1.DecodeCanonical(raw, &marker) || !marker.valid() {
		return PrepareMarker{}, ErrConfig
	}
	return marker, nil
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

// PrepareProtected authorizes the Pod and reads its complete approved batch
// using both native assertions and the sealed owner's TLS trust. The owner
// resolves all storage locators and returns values without an access token.
func PrepareProtected(ctx context.Context, config Config, ownerOrigin string, roots *x509.CertPool,
	podName, podUID, materialDigest string, profileAssertion, federationAssertion []byte) ([]Value, error) {
	pod := PrepareQuery{PodName: podName, PodUID: podUID, ProfileID: config.Scope.ProfileID,
		LaunchPlanDigest: config.Scope.LaunchPlanDigest, MaterialDigest: materialDigest}
	batch, err := PrepareProtectedBatch(ctx, config, ownerOrigin, roots, pod, "", profileAssertion, federationAssertion)
	return batch.Values, err
}

type ProtectedBatch struct {
	Marker PrepareMarker
	Values []Value
}

// PrepareProtectedBatch returns the complete batch and its validated response
// identity. An empty attemptID starts a new attempt. Reusing an attemptID
// still requires assertions accepted by the owner for this request.
func PrepareProtectedBatch(ctx context.Context, config Config, ownerOrigin string, roots *x509.CertPool,
	pod PrepareQuery, attemptID string, profileAssertion, federationAssertion []byte) (ProtectedBatch, error) {
	return prepareProtectedBatch(ctx, config, ownerOrigin, roots, pod, attemptID, 0, profileAssertion, federationAssertion)
}

// PrepareProtectedJobBatch requires the authenticated delivery owner to
// acknowledge durable issuance before the launcher accepts any batch.
func PrepareProtectedJobBatch(ctx context.Context, config Config, ownerOrigin string, roots *x509.CertPool,
	pod PrepareQuery, attemptID string, profileAssertion, federationAssertion []byte) (ProtectedBatch, error) {
	return prepareProtectedBatch(ctx, config, ownerOrigin, roots, pod, attemptID, DurableJobPrepareVersion, profileAssertion, federationAssertion)
}

func prepareProtectedBatch(ctx context.Context, config Config, ownerOrigin string, roots *x509.CertPool,
	pod PrepareQuery, attemptID string, jobPrepareVersion int, profileAssertion, federationAssertion []byte) (ProtectedBatch, error) {
	if _, err := config.references(); err != nil || !validTrust(roots) || !validProtectedOwnerOrigin(config, ownerOrigin) ||
		!ValidFederatedAudiences(config.SubjectTokenAudience, config.Issuer, config.VaultAudience) ||
		(!config.JobMigration.IsZero() && jobPrepareVersion != DurableJobPrepareVersion) ||
		pod.ProfileID != config.Scope.ProfileID || pod.LaunchPlanDigest != config.Scope.LaunchPlanDigest {
		return ProtectedBatch{}, ErrConfig
	}
	if attemptID == "" {
		attempt, err := uuid.NewRandom()
		if err != nil {
			return ProtectedBatch{}, ErrVault
		}
		attemptID = attempt.String()
	}
	request := PrepareRequest{Version: PrepareWireVersion, AttemptID: attemptID, Pod: pod,
		ProfileAssertion: profileAssertion, FederationAssertion: federationAssertion, JobPrepareVersion: jobPrepareVersion}
	if !request.Valid() {
		return ProtectedBatch{}, ErrConfig
	}
	wire, err := EncodePrepare(request)
	defer clear(wire)
	if err != nil || len(wire) > MaxPrepareRequest {
		return ProtectedBatch{}, ErrConfig
	}
	budget := MaxPrepareDuration
	if jobPrepareVersion == 0 {
		budget = MaxDeploymentPrepareDuration
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ownerOrigin+PreparePath, bytes.NewReader(wire))
	if err != nil {
		return ProtectedBatch{}, ErrConfig
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	client := newHTTPSClient(roots)
	defer client.CloseIdleConnections()
	raw := requestJSON(client, req, MaxPrepareResponse)
	defer clear(raw)
	var response PrepareResponse
	defer func() { clear(response.Values) }()
	expected := preparedFileVersions(config)
	if !jwsv1.DecodeCanonical(raw, &response) || response.Version != PrepareWireVersion || response.AttemptID != request.AttemptID ||
		response.Pod != request.Pod || response.Values == nil || len(response.Values) != len(expected) || ctx.Err() != nil ||
		(response.JobAcknowledgement != nil) != (jobPrepareVersion == DurableJobPrepareVersion) ||
		(jobPrepareVersion == DurableJobPrepareVersion && !response.JobAcknowledgement.Matches(config.Scope, pod, attemptID)) {
		return ProtectedBatch{}, ErrVault
	}
	values := make([]Value, 0, len(response.Values))
	for _, item := range response.Values {
		version, err := strconv.ParseInt(item.Version, 10, 64)
		if want, ok := expected[item.FileName]; err != nil || !ok || want != item.Version ||
			len(item.Value) > 256<<10 || strings.ContainsRune(item.Value, 0) {
			clear(values)
			return ProtectedBatch{}, ErrVault
		}
		delete(expected, item.FileName)
		values = append(values, Value{FileName: item.FileName, Version: version, Value: item.Value})
	}
	marker := PrepareMarker{Version: response.Version, AttemptID: response.AttemptID, Pod: response.Pod}
	if response.JobAcknowledgement != nil {
		marker.ReceiptDigest = response.JobAcknowledgement.ReceiptDigest
	}
	return ProtectedBatch{Marker: marker, Values: values}, nil
}

func preparedFileVersions(config Config) map[string]string {
	expected := make(map[string]string, len(config.Bindings)+2)
	for _, binding := range config.Bindings {
		expected[binding.FileName] = binding.Version
	}
	if config.JobMigration.Valid() {
		version := strconv.Itoa(MigrationFileVersion)
		expected[MigrationDatabaseURLFile], expected[MigrationDatabaseCAFile] = version, version
	}
	return expected
}

func newHTTPSClient(roots *x509.CertPool) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots.Clone()},
			// Each bearer is used by one request, without implicit HTTP retry or proxy.
			DisableKeepAlives: true, DisableCompression: true, Protocols: protocols,
			MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func requestJSON(client *http.Client, req *http.Request, limit int64) []byte {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > limit || len(resp.Header.Values("Content-Type")) != 1 ||
		len(resp.Header.Values("Content-Encoding")) != 0 {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit || req.Context().Err() != nil {
		clear(raw)
		return nil
	}
	return raw
}
