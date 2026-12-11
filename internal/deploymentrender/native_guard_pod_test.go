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

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testworkload"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	nativeGuardReleaseFile = "IORI_TEST_NATIVE_GUARD_RELEASE_FILE"
	nativeGuardPodDir      = "IORI_TEST_NATIVE_GUARD_POD_DIR"
	nativeGuardProfileDir  = "IORI_TEST_NATIVE_EFFECT_KUBE_DIR"
	nativeGuardJoinFile    = "IORI_TEST_NATIVE_GUARD_JOIN_INPUT_FILE"
	nativeGuardCanonical   = "IORI_TEST_NATIVE_GUARD_CANONICAL_CONFIG"
	nativeGuardACL         = "IORI_TEST_NATIVE_GUARD_PROJECTION_ACL_DIGEST"
	nativeGuardProfilePin  = "IORI_D6_NATIVE_PROJECTION_PROFILE_DIGEST"
	nativeGuardVaultOrigin = "IORI_D6_NATIVE_PROJECTION_VAULT_ORIGIN"
)

// TestEmitNativeGuardDeploymentRelease is invoked before the fixture creates
// its only Pod. It uses the stock renderer and binds the delivery material to
// the live API identities. The optional worker fixture reads the installed OCI
// image through the stock registry backend.
func TestEmitNativeGuardDeploymentRelease(t *testing.T) {
	destination := os.Getenv(nativeGuardReleaseFile)
	if destination == "" {
		t.Skip("requires the private native Guard release output path")
	}
	_, release, joined := nativeGuardLaunch(t)
	writeNativeGuardRelease(t, destination, release)
	if destination := os.Getenv(nativeGuardJoinFile); destination != "" {
		writeNativeGuardRelease(t, destination, joined)
	}
	if _, worker := os.LookupEnv(nativeGuardOCIStateFile); worker {
		t.Logf("native Guard worker release source sha256 %s", release.Source)
	} else {
		t.Logf("synthetic admission source sha256 %s", release.Source)
	}
}

func writeNativeGuardRelease(t *testing.T, destination string, payload any) {
	t.Helper()
	if !filepath.IsAbs(destination) {
		t.Fatal("native release file must be absolute")
	}
	data, err := json.Marshal(payload)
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
}

// This private test artifact is the input to the renderer. The live Plan
// owner publishes and measures the protected record independently.
type nativeGuardJoinInputs struct {
	Version           int                          `json:"version"`
	Source            string                       `json:"source"`
	TemplateSHA256    string                       `json:"templateSha256"`
	Renderer          nativeGuardRendererPins      `json:"renderer"`
	Target            json.RawMessage              `json:"target"`
	Plan              *effectreadback.WorkloadPlan `json:"plan"`
	OCI               registry.LaunchImage         `json:"oci"`
	MaterialAuthority nativeGuardMaterialAuthority `json:"materialAuthority"`
}

type nativeGuardRendererPins struct {
	Key                    workloadfence.Key    `json:"key"`
	Object                 workloadfence.Object `json:"object"`
	ComponentID            string               `json:"componentId"`
	ServiceAccountUID      string               `json:"serviceAccountUid"`
	CarrierImage           string               `json:"carrierImage"`
	RuntimeClassName       string               `json:"runtimeClassName"`
	ReadOnlyRootFilesystem bool                 `json:"readOnlyRootFilesystem"`
	Labels                 map[string]string    `json:"labels"`
	RunAsUser              int64                `json:"runAsUser"`
	RunAsGroup             int64                `json:"runAsGroup"`
}

type nativeGuardMaterialAuthority struct {
	KanameOrigin         string `json:"kanameOrigin"`
	VaultOrigin          string `json:"vaultOrigin"`
	VaultNamespace       string `json:"vaultNamespace"`
	IoriKVMount          string `json:"ioriKvMount"`
	FederationIssuer     string `json:"federationIssuer"`
	DeliveryKeyID        string `json:"deliveryKeyId"`
	ProtectedOwnerOrigin string `json:"protectedOwnerOrigin"`
	SubjectID            string `json:"subjectId"`
	InstallationID       string `json:"installationId"`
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

func nativeGuardLaunch(t *testing.T) (*ApprovedLaunch, nativeGuardRelease, nativeGuardJoinInputs) {
	t.Helper()
	directory := os.Getenv(nativeGuardProfileDir)
	var profile nativeGuardProfile
	if err := json.Unmarshal(nativeGuardFile(t, directory, "profile.json", 16<<10), &profile); err != nil {
		t.Fatal("invalid native release profile")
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
	// A newly seeded Iori Environment exposes the explicit base policy in
	// GetTarget. The Guard hashes this state into its observation opening.
	target.TrustedBuildState = &ioriv1.TrustedBuildState{
		Mode: "base", AssignmentGeneration: target.GetTarget().GetGeneration(),
		RequiredPlatforms: []string{platform}, TransitionOpen: proto.Bool(false),
	}
	component := target.Current.Spec.Components[0]
	component.Replicas = proto.Int32(1)
	plan.Scope.Address = address
	plan.ClusterID, plan.NamespaceUID, plan.ServiceAccountUID = profile.ClusterID, profile.NamespaceUID, profile.ServiceAccountUID
	workerPath, workerMode := os.LookupEnv(nativeGuardOCIStateFile)
	canonical := os.Getenv(nativeGuardCanonical) == "1" || workerMode
	projectID, kanameOrigin := "project-a", "https://kaname.test"
	deliveryKeyID := "native-fixture-issuer"
	identity := testworkload.Identity{
		Issuer: "https://kaname.test/federation", FederationAudience: "https://kaname.test/federation",
		VaultAudience: plan.VaultAudience, SubjectID: "service_account:native-fixture",
	}
	authorityFile, hasAuthority := os.LookupEnv(testworkload.AuthorityEnv)
	identityFile, hasIdentity := os.LookupEnv(testworkload.IdentityEnv)
	if hasAuthority || hasIdentity {
		authority, enrolled, err := testworkload.ReadKaname(authorityFile, identityFile)
		if !workerMode || err != nil || authority.AccountID != profile.Namespace || authority.ApplicationID != profile.ServiceAccount {
			t.Fatal("live Kaname enrolment does not match the installed native workload namespace and ServiceAccount")
		}
		if _, err := authority.ReadJWKSCA(); err != nil {
			t.Fatal("live Kaname enrolment has no valid issuer trust pin")
		}
		projectID, kanameOrigin, identity = authority.ProjectID, authority.KanameIssuer, enrolled
		deliveryKeyID = identity.OAuthClientID
		plan.DirectDelivery.SubjectTokenAudience = testworkload.ProfileAudience
		plan.VaultAudience = identity.VaultAudience
	}
	if canonical {
		setCanonicalNativeGuardConfig(t, &cfg, target, plan, projectID)
		address = cfg.Key.Address
	}

	var ca []byte
	var worker *nativeGuardWorkerInputs
	ownerOrigin, vaultOrigin := "https://owner.test", "https://vault.test"
	if workerMode {
		worker = openNativeGuardWorkerInputs(t, workerPath)
		cfg.ImageSource, cfg.CarrierImage = worker.backend, worker.oci.Carrier.Reference
		component.Kind, component.Image = worker.oci.Workload.Kind, worker.oci.Payload.Reference
		component.ContainerPort, component.ReadinessProbe = nil, nil
		component.Command = &ioriv1.StringValues{Values: worker.oci.Workload.Command}
		component.Args = &ioriv1.StringValues{Values: worker.oci.Workload.Args}
		ca, ownerOrigin, vaultOrigin = worker.ownerCA, worker.ownerOrigin, worker.projection.Origin
		plan.ProfileDigest, plan.ACLDigest = worker.projection.ProfileDigest, worker.projection.ACLDigest
	} else {
		ca = nativeGuardFile(t, directory, "delivery-owner-ca.pem", 64<<10)
		digest := os.Getenv(nativeGuardACL)
		if digest != "" {
			if !workloaddelivery.ValidMaterialDigest(digest) {
				t.Fatal("invalid externally measured Projection ACL digest")
			}
			plan.ACLDigest = digest
		}
		profilePin, origin := os.Getenv(nativeGuardProfilePin), os.Getenv(nativeGuardVaultOrigin)
		if profilePin != "" || origin != "" {
			endpoint := vaultkv.Endpoint{Origin: origin, KVMount: "iori", AuthMode: vaultkv.AuthProtectedOAuth}
			if !canonical || digest == "" || !workloaddelivery.ValidMaterialDigest(profilePin) || endpoint.Validate() != nil {
				t.Fatal("native guarded release requires the measured Vault profile and ACL together")
			}
			plan.ProfileDigest, vaultOrigin = profilePin, origin
		}
	}
	if _, err := workloaddelivery.DecodeProtectedOwnerRoots(ca); err != nil {
		t.Fatal("invalid native fixture public CA")
	}
	setSpecDigest(t, target)
	image, err := cfg.ImageSource.ReadLaunchImage(t.Context(), component.Image, platform)
	if err != nil {
		t.Fatal("cannot read native Guard OCI launch image")
	}
	argv, err := registry.ResolveOCIArgv(image.Config, image.ConfigDigest, component.Command, component.Args)
	if err != nil {
		t.Fatal("stock OCI launch resolution rejected the native Guard declaration")
	}
	if worker != nil {
		worker.verifyLaunch(t, image, argv)
	}
	direct := plan.DirectDelivery
	direct.FederationTokenAudience = identity.FederationAudience
	plan.LaunchPlanDigest, err = FederatedLaunchPlanDigest(image, cfg.CarrierImage, plan.Render, argv, *direct, plan.VaultAudience)
	if err != nil {
		t.Fatal("cannot derive the native Guard federated launch digest")
	}

	deliveryBindings := make([]workloaddelivery.Binding, 0, len(plan.Render))
	for _, render := range plan.Render {
		for _, binding := range plan.Bindings {
			if binding.Slot == render.Slot {
				deliveryBindings = append(deliveryBindings, workloaddelivery.Binding{
					Reference: workloaddelivery.Reference{Path: render.VaultDataPath, Version: strconv.FormatInt(int64(render.VaultKVVersion), 10)},
					Kind:      binding.Kind, Key: render.Key, FileName: render.FileName,
				})
			}
		}
	}

	delivery := workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{
			Version: 1,
			Scope: workloaddelivery.Scope{
				InstallationID: cfg.Key.InstallationID, ClusterID: cfg.Object.ClusterID, AccountID: address.AccountID,
				ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
				ComponentID: cfg.ComponentID, NamespaceUID: cfg.Object.NamespaceUID, ServiceAccountUID: cfg.ServiceAccountUID,
				ProfileID: plan.ProfileID, ProfileDigest: plan.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest,
				AssignmentGeneration: strconv.FormatInt(plan.Scope.AssignmentGeneration, 10), Revision: strconv.FormatInt(plan.Scope.SpecRevision, 10),
			},
			KanameOrigin: kanameOrigin, VaultOrigin: vaultOrigin,
			Issuer: identity.Issuer, SubjectTokenAudience: direct.SubjectTokenAudience, VaultAudience: plan.VaultAudience,
			KeyID: deliveryKeyID, SubjectID: identity.SubjectID,
			Bindings: deliveryBindings,
		},
		PodUIDFile:    workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile: workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
		Protected: &workloaddelivery.ProtectedOwner{Origin: ownerOrigin,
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
	sourceInput := plan.LaunchPlanDigest
	if plan.ACLDigest != "" {
		sourceInput += "\x00" + plan.ACLDigest
	}
	source := fmt.Sprintf("%x", sha256.Sum256([]byte(sourceInput)))
	targetWire, err := protojson.Marshal(target)
	if err != nil {
		t.Fatal("cannot serialize the exact renderer target")
	}
	joined := nativeGuardJoinInputs{
		Version: 1, Source: source, TemplateSHA256: fmt.Sprintf("%x", sha256.Sum256(change.Template)),
		Renderer: nativeGuardRendererPins{
			Key: cfg.Key, Object: cfg.Object, ComponentID: cfg.ComponentID, ServiceAccountUID: cfg.ServiceAccountUID,
			CarrierImage: cfg.CarrierImage, RuntimeClassName: cfg.RuntimeClassName, ReadOnlyRootFilesystem: cfg.ReadOnlyRootFilesystem,
			Labels: cfg.Labels, RunAsUser: cfg.RunAsUser, RunAsGroup: cfg.RunAsGroup,
		},
		Target: targetWire, Plan: plan, OCI: image,
		MaterialAuthority: nativeGuardMaterialAuthority{
			KanameOrigin: delivery.Delivery.KanameOrigin, VaultOrigin: delivery.Delivery.VaultOrigin,
			VaultNamespace: delivery.Delivery.Scope.VaultNamespace, IoriKVMount: "iori",
			FederationIssuer: delivery.Delivery.Issuer, DeliveryKeyID: delivery.Delivery.KeyID,
			ProtectedOwnerOrigin: delivery.Protected.Origin, SubjectID: delivery.Delivery.SubjectID,
			InstallationID: cfg.Key.InstallationID,
		},
	}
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
	}, joined
}

func setCanonicalNativeGuardConfig(t *testing.T, cfg *Config, target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan, projectID string) {
	t.Helper()
	cfg.Key.InstallationID, cfg.Key.OwnerID, cfg.Key.TargetID = "installation-a", "effect-a", "target-a"
	cfg.Key.Address.ProjectID, cfg.ComponentID = projectID, "web"
	target.Target.Address.ProjectId = cfg.Key.Address.ProjectID
	component := target.Current.Spec.Components[0]
	component.ComponentId = cfg.ComponentID
	component.Bindings = component.Bindings[:1]
	component.Bindings[0].Ref.Id = "icf-00000000000000001"
	plan.Scope.Address = cfg.Key.Address
	plan.Target.TargetID = cfg.Key.TargetID
	plan.ComponentID = cfg.ComponentID
	plan.Bindings = plan.Bindings[1:]
	plan.Bindings[0].ID = component.Bindings[0].Ref.Id
	plan.Render = plan.Render[1:]
	address := cfg.Key.Address
	plan.Render[0].VaultDataPath = fmt.Sprintf("iori/data/%s/%s/%s/config/%s/%s", address.AccountID,
		address.ProjectID, address.EnvironmentID, plan.Bindings[0].ID, plan.Bindings[0].Version)
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{plan.Target})
	if !ok {
		t.Fatal("invalid canonical native Guard protected target")
	}
	plan.Scope.ProtectedTargetsDigest, target.ProtectedTargetsDigest = digest, digest
	target.ProtectedTargets[0].TargetId = plan.Target.TargetID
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
	approved, _, _ := nativeGuardLaunch(t)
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
