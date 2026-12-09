// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	nativeGuardReleaseFile = "IORI_TEST_NATIVE_GUARD_RELEASE_FILE"
	nativeGuardPodDir      = "IORI_TEST_NATIVE_GUARD_POD_DIR"
	nativeGuardProfileDir  = "IORI_TEST_NATIVE_EFFECT_KUBE_DIR"
)

// TestEmitNativeGuardDeploymentRelease is invoked before the fixture creates
// its only Pod. It uses the stock renderer and binds the delivery material to
// the live API identities. The deterministic descriptor supplies synthetic OCI
// bytes for the admission test. No registry pull or app runtime is asserted.
func TestEmitNativeGuardDeploymentRelease(t *testing.T) {
	destination := os.Getenv(nativeGuardReleaseFile)
	if destination == "" {
		t.Skip("requires the private native Guard release output path")
	}
	if !filepath.IsAbs(destination) {
		t.Fatal("native release file must be absolute")
	}
	_, release := nativeGuardLaunch(t)
	data, err := json.Marshal(release)
	if err != nil {
		t.Fatal("cannot encode native Guard release")
	}
	file, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		t.Fatal("cannot create private native Guard release file")
	}
	_, err = file.Write(data)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatal("cannot write private native Guard release file")
	}
	t.Logf("synthetic admission source sha256 %s", release.Source)
}

type nativeGuardRelease struct {
	Source       string                          `json:"source"`
	CarrierImage string                          `json:"carrierImage"`
	Approval     *launchadmission.DirectApproval `json:"approval"`
	Template     json.RawMessage                 `json:"template"`
	ConfigMap    map[string]any                  `json:"configMap"`
	RuntimeClass map[string]any                  `json:"runtimeClass"`
}

type nativeGuardProfile struct {
	ClusterID         string            `json:"clusterId"`
	Namespace         string            `json:"namespace"`
	NamespaceUID      string            `json:"namespaceUid"`
	Deployment        string            `json:"deployment"`
	DeploymentUID     string            `json:"deploymentUid"`
	ServiceAccount    string            `json:"serviceAccount"`
	ServiceAccountUID string            `json:"serviceAccountUid"`
	SelectorLabels    map[string]string `json:"selectorLabels"`
}

func nativeGuardLaunch(t *testing.T) (*ApprovedLaunch, nativeGuardRelease) {
	t.Helper()
	directory := os.Getenv(nativeGuardProfileDir)
	var profile nativeGuardProfile
	if err := json.Unmarshal(nativeGuardFile(t, directory, "profile.json", 16<<10), &profile); err != nil {
		t.Fatal("invalid native release profile")
	}
	ca := nativeGuardFile(t, directory, "delivery-owner-ca.pem", 64<<10)
	if _, err := workloaddelivery.DecodeProtectedOwnerRoots(ca); err != nil {
		t.Fatal("invalid native fixture public CA")
	}
	cfg, target, plan := directRenderFixture(t)
	cfg.VaultAddress, cfg.VaultAgentImage, cfg.VaultTLSSecret, cfg.VaultTLSCAFile = "", "", "", ""
	address := cfg.Key.Address
	address.AccountID, address.ApplicationID, address.EnvironmentID = profile.Namespace, profile.ServiceAccount, "ien-00000000000000001"
	cfg.Key.Address = address
	cfg.Object.ClusterID, cfg.Object.Namespace, cfg.Object.NamespaceUID = profile.ClusterID, profile.Namespace, profile.NamespaceUID
	cfg.Object.Name, cfg.Object.UID = profile.Deployment, profile.DeploymentUID
	cfg.ServiceAccountUID, cfg.Labels = profile.ServiceAccountUID, profile.SelectorLabels
	target.Target.Address.AccountId, target.Target.Address.ApplicationId = address.AccountID, address.ApplicationID
	target.Target.Address.EnvironmentId = address.EnvironmentID
	target.Current.Spec.Components[0].Replicas = proto.Int32(1)
	setSpecDigest(t, target)
	plan.Scope.Address = address
	plan.ClusterID, plan.NamespaceUID, plan.ServiceAccountUID = profile.ClusterID, profile.NamespaceUID, profile.ServiceAccountUID
	setFederatedLaunchDigest(t, cfg, plan)

	direct := plan.DirectDelivery
	delivery := workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{
			Version: 1,
			Scope: workloaddelivery.Scope{
				InstallationID: cfg.Key.InstallationID, ClusterID: cfg.Object.ClusterID, AccountID: address.AccountID,
				ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
				ComponentID: cfg.ComponentID, NamespaceUID: cfg.Object.NamespaceUID, ServiceAccountUID: cfg.ServiceAccountUID,
				ProfileID: plan.ProfileID, ProfileDigest: plan.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest,
				AssignmentGeneration: "7", Revision: "11",
			},
			KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test",
			Issuer: direct.FederationTokenAudience, SubjectTokenAudience: direct.SubjectTokenAudience, VaultAudience: plan.VaultAudience,
			KeyID: "native-fixture-issuer", SubjectID: "service_account:native-fixture",
			Bindings: []workloaddelivery.Binding{
				{Reference: workloaddelivery.Reference{Path: plan.Render[0].VaultDataPath, Version: "7"}, Kind: "database", Key: "url", FileName: "database.json"},
				{Reference: workloaddelivery.Reference{Path: plan.Render[1].VaultDataPath, Version: "1"}, Kind: "config", Key: "mode", FileName: "mode.json"},
			},
		},
		PodUIDFile:    workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile: workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
		Protected: &workloaddelivery.ProtectedOwner{Origin: "https://owner.test",
			FederationTokenAudience: direct.FederationTokenAudience},
	}
	material, err := json.Marshal(delivery)
	if err != nil {
		t.Fatal("cannot serialize native Guard fixture material")
	}
	if _, err := workloaddelivery.DecodeFileConfig(material); err != nil || delivery.Delivery.Validate() != nil {
		t.Fatal("native Guard fixture material does not satisfy the stock direct delivery schema")
	}
	direct.MaterialDigest = workloaddelivery.ProtectedMaterialDigest(material, ca)
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal("cannot configure the native Guard renderer")
	}
	change, err := renderer.Render(t.Context(), cfg.Key, target, plan)
	if err != nil {
		t.Fatal("stock renderer rejected the native Guard fixture")
	}
	launch, err := renderer.RenderApprovedLaunch(t.Context(), cfg.Key, target, plan)
	if err != nil {
		t.Fatal("cannot independently render the approved native Guard Pod")
	}

	// The source pin binds the immutable image, carrier, OCI config and argv,
	// private render set and audiences through the canonical launch digest.
	source := fmt.Sprintf("%x", sha256.Sum256([]byte(plan.LaunchPlanDigest)))
	return launch, nativeGuardRelease{
		Source: source, CarrierImage: cfg.CarrierImage, Approval: launch.direct, Template: change.Template,
		ConfigMap: map[string]any{
			"apiVersion": "v1", "kind": "ConfigMap",
			"metadata":  map[string]string{"name": direct.ConfigMap, "namespace": cfg.Object.Namespace},
			"immutable": true, "data": map[string]string{workloaddelivery.ConfigFileName: string(material), workloaddelivery.OwnerCAFileName: string(ca)},
		},
		RuntimeClass: map[string]any{
			"apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass",
			"metadata": map[string]string{"name": cfg.RuntimeClassName}, "handler": "runc",
		},
	}
}

type nativeGuardPodEvidence struct {
	Origin            string            `json:"origin"`
	Namespace         string            `json:"namespace"`
	NamespaceUID      kubeobserve.UID   `json:"namespaceUid"`
	ServiceAccount    string            `json:"serviceAccount"`
	ServiceAccountUID kubeobserve.UID   `json:"serviceAccountUid"`
	Deployment        string            `json:"deployment"`
	DeploymentUID     kubeobserve.UID   `json:"deploymentUid"`
	ReplicaSet        string            `json:"replicaSet"`
	ReplicaSetUID     kubeobserve.UID   `json:"replicaSetUid"`
	SelectorLabels    map[string]string `json:"selectorLabels"`
	PodName           string            `json:"podName"`
	PodUID            kubeobserve.UID   `json:"podUid"`
	AuditID           string            `json:"auditId"`
	Digest            string            `json:"digest"`
	Creator           string            `json:"creator"`
	Webhook           string            `json:"webhook"`
}

func TestNativeGuardDeploymentPod(t *testing.T) {
	directory := os.Getenv(nativeGuardPodDir)
	if directory == "" {
		t.Skip("requires the explicit disposable K3s admitted Deployment Pod fixture")
	}
	var evidence nativeGuardPodEvidence
	decoder := json.NewDecoder(bytes.NewReader(nativeGuardFile(t, directory, "pod.json", 16<<10)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&evidence); err != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("invalid private native Guard Pod pin")
	}
	origin, err := url.Parse(evidence.Origin)
	if err != nil || origin.Scheme != "https" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" || !net.ParseIP(origin.Hostname()).IsLoopback() || origin.Port() == "" {
		t.Fatal("native Guard API requires an explicitly forwarded loopback HTTPS port")
	}
	port, err := strconv.ParseUint(origin.Port(), 10, 16)
	if err != nil || port == 0 {
		t.Fatal("invalid native Guard API port")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(nativeGuardFile(t, directory, "ca.pem", 64<<10)) {
		t.Fatal("invalid native Guard API CA")
	}
	token := string(nativeGuardFile(t, directory, "pod-reader.token", 16<<10))
	config := kubeobserve.Config{
		Origin: evidence.Origin, RootCAs: roots, Namespace: evidence.Namespace, MatchLabels: evidence.SelectorLabels,
		Credentials: func(ctx context.Context) (string, error) { return token, ctx.Err() }, Timeout: 5 * time.Second,
	}
	collection, err := kubeobserve.New(config)
	if err != nil {
		t.Fatal("cannot configure stock Guard Pod LIST")
	}
	snapshot, err := collection.List(t.Context())
	if err != nil || len(snapshot.Pods) != 1 || snapshot.Pods[0].UID != evidence.PodUID || snapshot.Pods[0].Name != evidence.PodName {
		t.Fatal("stock collection did not observe the one actually admitted Pod")
	}
	reader, err := kubeobserve.NewPodProvenanceReader(kubeobserve.PodProvenanceConfig{
		Config: config, NamespaceUID: evidence.NamespaceUID,
		Deployment: &kubeobserve.DeploymentProvenancePin{
			Name: evidence.Deployment, UID: evidence.DeploymentUID, ServiceAccountName: evidence.ServiceAccount,
			ServiceAccountUID: evidence.ServiceAccountUID,
		},
	})
	if err != nil || !reader.SameCollection(collection) {
		t.Fatal("cannot configure stock native Guard Deployment Pod provenance")
	}
	// The exporter copies the exact unmodified Metadata record. The full Guard
	// uses the same selector inside its owner-local MetadataAuditFile.
	raw := nativeGuardFile(t, directory, "pod-create.jsonl", kubeobserve.MaxMetadataAuditEventBytes+1)
	defer clear(raw)
	event, complete := bytes.CutSuffix(raw, []byte{'\n'})
	audit, err := kubeobserve.NewMetadataPodCreateSelector(evidence.Webhook, evidence.Namespace, evidence.Creator)
	if err != nil || !complete || bytes.IndexByte(event, '\n') != -1 {
		t.Fatal("invalid native Metadata fixture framing or scope")
	}
	if match, err := audit.Matches(event, evidence.PodUID); err != nil || !match {
		t.Fatal("stock audit selector did not select the exact Pod UID")
	}
	approved, _ := nativeGuardLaunch(t)
	query := kubeobserve.PodCreateAuditQuery{
		WebhookName: evidence.Webhook, Creator: evidence.Creator,
		PodProvenanceQuery: kubeobserve.PodProvenanceQuery{
			Name: evidence.PodName, UID: evidence.PodUID, ServiceAccountName: evidence.ServiceAccount,
			ServiceAccountUID: evidence.ServiceAccountUID,
			Owner: kubeobserve.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet",
				Name: evidence.ReplicaSet, UID: evidence.ReplicaSetUID, Controller: true},
		},
	}
	birth, err := reader.VerifyAdmittedLaunch(t.Context(), query, event, approved.VerifyPod)
	if err != nil || birth.AuditID != evidence.AuditID || birth.TemplateDigest != evidence.Digest ||
		birth.NamespaceUID != evidence.NamespaceUID || birth.ServiceAccountUID != evidence.ServiceAccountUID ||
		birth.Deployment.UID != evidence.DeploymentUID || birth.Controller != query.Owner ||
		!approved.IsDeployment(birth.Deployment.Name, string(birth.Deployment.UID)) {
		t.Fatal("stock launch, Metadata CREATE and live Deployment ownership did not join")
	}
	t.Logf("native Deployment Pod admission verified deployment=%s replicaSet=%s pod=%s audit=%s",
		birth.Deployment.UID, birth.Controller.UID, birth.Pod.UID, birth.AuditID)
}

func nativeGuardFile(t *testing.T, directory, name string, limit int64) []byte {
	t.Helper()
	dir, err := os.Lstat(directory)
	if err != nil || !filepath.IsAbs(directory) || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		t.Fatal("native Guard fixture requires an absolute private directory")
	}
	path := filepath.Join(directory, name)
	meta, err := os.Lstat(path)
	if err != nil || !meta.Mode().IsRegular() || meta.Mode().Perm()&0077 != 0 || meta.Size() > limit {
		t.Fatalf("invalid private native Guard fixture file %s", name)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("could not open native Guard fixture file %s", name)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		t.Fatalf("could not read bounded native Guard fixture file %s", name)
	}
	return raw
}
