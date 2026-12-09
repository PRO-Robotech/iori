// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/controllerreport"
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type nativeEffectClientFiles struct {
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	CAFile          string `json:"caFile"`
}

type nativeEffectDriverConfig struct {
	Version           int                     `json:"version"`
	JoinInputFile     string                  `json:"joinInputFile"`
	IoriReadyFile     string                  `json:"ioriReadyFile"`
	EffectAppliedFile string                  `json:"effectAppliedFile"`
	ActivationFile    string                  `json:"activationFile"`
	Guard             nativeEffectClientFiles `json:"guard"`
	Reporter          nativeEffectClientFiles `json:"reporter"`
	Effect            struct {
		nativeEffectClientFiles
		Origin  string `json:"origin"`
		PeerURI string `json:"peerUri"`
	} `json:"effect"`
	Kubernetes struct {
		Origin    string `json:"origin"`
		CAFile    string `json:"caFile"`
		TokenFile string `json:"tokenFile"`
	} `json:"kubernetes"`
}

type nativeEffectReady struct {
	Version         int    `json:"version"`
	Origin          string `json:"origin"`
	ServerURI       string `json:"serverURI"`
	PrivateAudience string `json:"privateAudience"`
	ControllerID    string `json:"controllerID"`
	AccountID       string `json:"accountID"`
	EnvironmentID   string `json:"environmentID"`
	nativeEffectPair
}

type nativeEffectPair struct {
	Generation string `json:"assignmentGeneration"`
	Revision   string `json:"specRevision"`
	Inventory  string `json:"protectedTargetsDigest"`
}

type nativeEffectResponse struct {
	Version  int    `json:"version"`
	Action   string `json:"action"`
	Progress struct {
		Sequence string                   `json:"sequence"`
		State    workloadfence.FenceState `json:"state"`
		Pair     *nativeEffectPair        `json:"pair"`
	} `json:"progress"`
	Measurement struct {
		State       workloadfence.FenceState `json:"state"`
		InstalledAt time.Time                `json:"installedAt"`
		MeasuredAt  time.Time                `json:"measuredAt"`
		ReadAt      time.Time                `json:"readAt"`
	} `json:"measurement"`
	Proof        json.RawMessage `json:"proof"`
	ChangeDigest string          `json:"changeDigest"`
	Command      struct {
		ID           string `json:"commandId"`
		ChangeDigest string `json:"changeDigest"`
		State        string `json:"state"`
	} `json:"command"`
	raw json.RawMessage
}

func TestNativeGuardStockEffectDriver(t *testing.T) {
	path := os.Getenv("IORI_TEST_NATIVE_GUARD_STOCK_EFFECT_DRIVER")
	if path == "" {
		t.Skip("requires installed native Iori, Effect and Kubernetes fixture profiles")
	}
	var config nativeEffectDriverConfig
	readNativeEffectJSON(t, path, &config)
	if config.Version != 1 || !filepath.IsAbs(config.EffectAppliedFile) || !filepath.IsAbs(config.ActivationFile) {
		t.Fatal("invalid native stock Effect driver configuration")
	}
	release := readNativeGuardJoinInput(t, config.JoinInputFile)
	var ready nativeEffectReady
	readNativeEffectJSON(t, config.IoriReadyFile, &ready)
	scope := release.record.Selection.Scope
	pair := nativeEffectPair{Generation: strconv.FormatInt(scope.AssignmentGeneration, 10),
		Revision: strconv.FormatInt(scope.SpecRevision, 10), Inventory: scope.ProtectedTargetsDigest}
	if ready.Version != 1 || ready.AccountID != scope.Address.AccountID ||
		ready.EnvironmentID != scope.Address.EnvironmentID || ready.nativeEffectPair != pair {
		t.Fatal("Iori and stock Effect fixture do not agree on the exact rendered release")
	}

	exchange := filepath.Dir(config.IoriReadyFile)
	readConfig := nativeEffectPrivateClient(t, ready, config.Guard, filepath.Join(exchange, "guard.bearer"))
	reportConfig := nativeEffectPrivateClient(t, ready, config.Reporter, filepath.Join(exchange, "reporter.bearer"))
	if bytes.Equal(readConfig.ClientCertificate.Certificate[0], reportConfig.ClientCertificate.Certificate[0]) {
		t.Fatal("native Iori reader and reporter require distinct mTLS leaves")
	}
	targets, err := controllertarget.Open(readConfig)
	if err != nil {
		t.Fatal("cannot open native Iori target client")
	}
	defer targets.Close()
	reports, err := controllerreport.Open(reportConfig)
	if err != nil {
		t.Fatal("cannot open native Iori report client")
	}
	defer reports.Close()
	effectCertificate, effectCA := nativeEffectTLS(t, config.Effect.nativeEffectClientFiles)
	control, err := ownerhttp.New(ownerhttp.Config{
		Origin: config.Effect.Origin, Path: "/v1/control", PeerURI: config.Effect.PeerURI,
		ClientCertificate: effectCertificate, RootCAs: effectCA, Timeout: 12 * time.Second,
		RequestLimit: 256 << 10, ResponseLimit: 256 << 10,
	})
	if err != nil {
		t.Fatal("cannot open the pinned stock Effect control listener")
	}
	kube, err := kubeobserve.NewWorkloadFence(kubeobserve.WorkloadFenceConfig{
		Config: kubeobserve.Config{Origin: config.Kubernetes.Origin, RootCAs: nativeEffectRoots(t, config.Kubernetes.CAFile),
			Namespace: release.object.Namespace, MatchLabels: release.labels, Credentials: nativeEffectBearer(config.Kubernetes.TokenFile),
			Timeout: 8 * time.Second},
		Object: release.object, SlotIdentity: &kubeobserve.WorkloadSlotIdentity{
			ServiceAccount: scope.Address.ApplicationID, ServiceAccountUID: release.serviceAccountUID, SelectorLabels: release.labels,
		},
	})
	if err != nil {
		t.Fatal("cannot configure independent native Deployment readback")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 95*time.Second)
	defer cancel()
	target := func() *ioriv1.ControllerTarget {
		t.Helper()
		value, err := targets.GetTarget(ctx, scope.Address.EnvironmentID)
		if err != nil || !proto.Equal(value.GetTarget().GetAddress(), release.target.GetTarget().GetAddress()) ||
			value.GetTarget().GetGeneration() != scope.AssignmentGeneration || value.GetTarget().GetRevision() != scope.SpecRevision ||
			value.GetCurrent().GetSpecDigest() != release.seed.declaration.Digest || value.GetProtectedTargetsDigest() != pair.Inventory ||
			len(value.GetProtectedTargets()) != 1 || !proto.Equal(value.GetProtectedTargets()[0], release.target.GetProtectedTargets()[0]) {
			t.Fatal("Iori private target differs from the installed release")
		}
		return value
	}
	if target().GetTarget().GetMode() != "pending_barrier" {
		t.Fatal("the native assignment must wait for the physical Effect barrier")
	}
	before, err := kube.Read(ctx)
	if err != nil || before.Gate != "bootstrap" || before.Command != "none" {
		t.Fatal("native Deployment must be the exact dormant bootstrap slot")
	}
	call := func(action string, fields map[string]any) nativeEffectResponse {
		t.Helper()
		request := map[string]any{"version": 1, "action": action}
		if action != "open" {
			request["pair"] = pair
		}
		for key, value := range fields {
			request[key] = value
		}
		payload, err := json.Marshal(request)
		if err != nil {
			t.Fatalf("cannot encode stock Effect step %s", action)
		}
		answer, err := control.Post(ctx, payload)
		var response nativeEffectResponse
		if err != nil || json.Unmarshal(answer, &response) != nil || response.Version != 1 || response.Action != action ||
			(response.Progress.Pair != nil && *response.Progress.Pair != pair) {
			t.Fatalf("stock Effect step %s failed or differed from the pinned release", action)
		}
		response.raw = answer
		return response
	}

	current := call("current", nil)
	if current.Progress.Sequence != "0" || current.Progress.State != "" {
		t.Fatal("native stock Effect journal unexpectedly contains an active slot")
	}
	prepared := call("prepare", map[string]any{"expectedSequence": current.Progress.Sequence})
	closed := call("advance", nil)
	if prepared.Progress.State != workloadfence.Closing || closed.Progress.State != workloadfence.Installed {
		t.Fatal("stock Effect did not physically install a closed workload fence")
	}
	fenced, err := kube.Read(ctx)
	if err != nil || !strings.HasPrefix(fenced.Gate, "closed-") || fenced.ResourceVersion == before.ResourceVersion {
		t.Fatal("independent readback did not find the installed closed workload fence")
	}
	measured := call("measure", nil).Measurement
	point := measured.MeasuredAt.Truncate(time.Millisecond)
	if measured.State != workloadfence.Installed || measured.InstalledAt.IsZero() ||
		point.Before(measured.InstalledAt) || measured.ReadAt.Before(measured.MeasuredAt) {
		t.Fatal("native measurement does not contain an exact closed millisecond")
	}
	observed := point.UTC().Format("2006-01-02T15:04:05.000000000Z")
	attested := call("attest", map[string]any{"observedAt": observed})
	var proof ioriv1.FenceProof
	if protojson.Unmarshal(attested.Proof, &proof) != nil || proof.GetMechanism() != "fenced_at_owner" ||
		!proto.Equal(proof.GetTarget(), release.target.GetProtectedTargets()[0]) || proof.GetAttestation() == "" {
		t.Fatal("stock Effect did not attest the exact installed closed fence")
	}

	commandKey := fmt.Sprintf("native-d6-%x", sha256.Sum256([]byte(release.seed.declaration.Digest+"\x00"+pair.Inventory)))
	_, err = reports.ReportAssignmentBarrier(ctx, &ioriv1.ReportAssignmentBarrierRequest{
		EnvironmentId: scope.Address.EnvironmentID,
		Barrier: &ioriv1.BarrierRequest{
			AssignmentGeneration: scope.AssignmentGeneration, DesiredRevision: proto.Int64(scope.SpecRevision),
			ProtectedTargetsDigest: pair.Inventory, ObservedAt: timestamppb.New(point), Proofs: []*ioriv1.FenceProof{&proof},
		},
	}, commandKey+"-barrier")
	if err != nil || target().GetTarget().GetMode() != "active" {
		t.Fatal("the genuine stock Effect attestation did not activate the native Iori assignment")
	}

	opening := call("open", map[string]any{"expectedSequence": closed.Progress.Sequence, "observedAt": observed,
		"targets": []map[string]string{{"kind": "workloads", "targetId": release.key.TargetID}},
		"proofs":  []json.RawMessage{attested.Proof}})
	opened := call("advance", nil)
	if opening.Progress.State != workloadfence.Opening || opened.Progress.State != workloadfence.Open {
		t.Fatal("stock Effect did not open its physical native workload fence")
	}
	openState, err := kube.Read(ctx)
	if err != nil || !strings.HasPrefix(openState.Gate, "open-") || openState.ResourceVersion == fenced.ResourceVersion {
		t.Fatal("independent readback did not find the open native workload fence")
	}

	preview := call("preview", nil)
	if !strings.HasPrefix(preview.ChangeDigest, "sha256:") || len(preview.ChangeDigest) != len("sha256:")+64 {
		t.Fatal("stock Effect preview did not supply the canonical workload change")
	}
	committed := call("execute", map[string]any{"commandId": commandKey, "changeDigest": preview.ChangeDigest})
	if committed.Command.ID != commandKey || committed.Command.ChangeDigest != preview.ChangeDigest || committed.Command.State != "committed" {
		t.Fatal("stock Effect did not commit the previewed native Deployment change")
	}
	after, image, err := kube.ReadApplicationImage(ctx)
	desired := release.seed.declaration.Spec.GetComponents()
	if err != nil || after.Object != release.object || after.Gate != openState.Gate || after.Command == openState.Command ||
		after.ResourceVersion == openState.ResourceVersion || len(desired) != 1 || image != desired[0].GetImage() {
		t.Fatal("independent native Deployment readback did not confirm the committed application image and command")
	}
	writeNativeEffectResult(t, config.ActivationFile, map[string]json.RawMessage{
		"attest": attested.raw, "opened": opened.raw, "execute": committed.raw,
	})
	writeNativeEffectResult(t, config.EffectAppliedFile, map[string]string{
		"deploymentUid": after.Object.UID, "resourceVersion": after.ResourceVersion, "gate": after.Gate, "command": after.Command,
	})
	t.Logf("stock Effect committed generation %s revision %s through its physical Deployment fence", pair.Generation, pair.Revision)
}

func nativeEffectPrivateClient(t *testing.T, ready nativeEffectReady, files nativeEffectClientFiles, bearer string) controllertarget.Config {
	t.Helper()
	cert, roots := nativeEffectTLS(t, files)
	return controllertarget.Config{
		Origin: ready.Origin, PeerURI: ready.ServerURI, ControllerID: ready.ControllerID,
		AccountID: ready.AccountID, PrivateAudience: ready.PrivateAudience,
		RootCAs: roots, ClientCertificate: cert, Credential: nativeEffectBearer(bearer), Timeout: 12 * time.Second,
	}
}

func nativeEffectTLS(t *testing.T, files nativeEffectClientFiles) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	certificate, err := trustedfile.Read(files.CertificateFile, 64<<10, false)
	if err != nil {
		t.Fatal("cannot read installed native Effect client certificate")
	}
	key, err := trustedfile.Read(files.KeyFile, 32<<10, true)
	if err != nil {
		t.Fatal("cannot read private native Effect client key")
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		t.Fatal("invalid installed native Effect client certificate")
	}
	return pair, nativeEffectRoots(t, files.CAFile)
}

func nativeEffectRoots(t *testing.T, path string) *x509.CertPool {
	t.Helper()
	raw, err := trustedfile.Read(path, 128<<10, false)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(raw) {
		t.Fatal("invalid installed native Effect trust root")
	}
	return roots
}

func nativeEffectBearer(path string) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		raw, err := trustedfile.Read(path, 32<<10, true)
		defer clear(raw)
		if err != nil || len(bytes.TrimSpace(raw)) == 0 {
			return "", errors.New("native Effect fixture credential is unavailable")
		}
		return string(bytes.TrimSpace(raw)), nil
	}
}

func readNativeEffectJSON(t *testing.T, path string, destination any) {
	t.Helper()
	raw, err := trustedfile.Read(path, 64<<10, true)
	if err != nil || json.Unmarshal(raw, destination) != nil {
		t.Fatal("invalid private native stock Effect fixture input")
	}
}

func writeNativeEffectResult(t *testing.T, path string, result any) {
	t.Helper()
	file, err := os.CreateTemp(filepath.Dir(path), ".effect-activation-*")
	if err != nil {
		t.Fatal("cannot create the native Effect handoff")
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(result)
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatal("cannot write the native Effect handoff")
	}
	if err := os.Link(file.Name(), path); err != nil {
		t.Fatal("cannot publish native Effect handoff atomically")
	}
}
