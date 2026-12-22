//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativeadmission"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	managedHTTPSFixtureWriter   = "a7abf8c8-1683-462b-9ae2-738a0d031901"
	managedHTTPSFixtureCert     = "a7abf8c8-1683-462b-9ae2-738a0d031902"
	managedHTTPSFixtureClass    = "a7abf8c8-1683-462b-9ae2-738a0d031903"
	managedHTTPSFixtureNS       = "a7abf8c8-1683-462b-9ae2-738a0d031904"
	managedHTTPSFixtureApp      = "a7abf8c8-1683-462b-9ae2-738a0d031905"
	managedHTTPSFixtureWorkload = "a7abf8c8-1683-462b-9ae2-738a0d031906"
	managedHTTPSFixtureAudit    = "a7abf8c8-1683-462b-9ae2-738a0d031907"
)

type managedHTTPSRuntimeFixture struct {
	config   assignmentControllerConfig
	workload *loadedAssignmentInstallationWorkload
	scope    ownercontrol.Scope
	version  kubeobserve.ManagedHTTPSRevision
	target   *ioriv1.ControllerTarget
	fence    workloadfence.Fence
	after    func(int)
	reads    int
}

// planManagedHTTPS prepares route inputs for tests of individual owners.
func (w *loadedAssignmentInstallationWorkload) planManagedHTTPS(ctx context.Context, scope ownercontrol.Scope,
	component string, version kubeobserve.ManagedHTTPSRevision,
) (*kubeobserve.ManagedHTTPSRoute, error) {
	runtime := w.managedHTTPS()
	if runtime == nil {
		return nil, kubeobserve.ErrManagedHTTPSPending
	}
	bound, err := runtime.authority.resolve(ctx, scope, component, version)
	if err != nil {
		return nil, err
	}
	if err := runtime.observer.VerifyCreateWorkload(ctx, bound.plan); err != nil {
		return nil, err
	}
	return bound.plan, nil
}

func TestManagedHTTPSRuntimeMountsOnServerTLSWithOptIn(t *testing.T) {
	f := newManagedHTTPSRuntimeFixture(t)
	config := f.workload.config.NativeAdmission
	enrolled := config.ManagedHTTPS
	config.ManagedHTTPS = nil
	server, err := f.workload.openNativeWorkloadAdmission(f.config, nil)
	if err != nil || f.workload.managedHTTPS() != nil {
		t.Fatalf("ordinary listener lost its optional behavior: %v", err)
	}
	for _, path := range []string{nativeadmission.ManagedHTTPSCreatePath, nativeadmission.ManagedHTTPSRequestPath} {
		if got := managedHTTPSFixtureReview(t, server, path, []byte("{}")).Code; got != http.StatusNotFound {
			t.Fatalf("disabled managed HTTPS mount %s returned status %d", path, got)
		}
	}
	config.ManagedHTTPS = enrolled
	server, err = f.workload.openNativeWorkloadAdmission(f.config, nil)
	if err != nil || f.workload.managedHTTPS() == nil || server.TLSConfig.ClientAuth != tls.NoClientCert || server.TLSConfig.ClientCAs != nil {
		t.Fatalf("could not enroll managed HTTPS on server TLS: %v", err)
	}
	if f.workload.managedHTTPS().registry != nil {
		t.Fatal("ordinary Managed HTTPS implicitly enabled registry publication")
	}
	for _, path := range []string{
		nativeadmission.ManagedHTTPSCreatePath,
		nativeadmission.ManagedHTTPSRequestPath,
		nativeadmission.NativeCreatePath,
		nativeadmission.NativeUpdatePath,
	} {
		if got := managedHTTPSFixtureReview(t, server, path, []byte("{}")).Code; got != http.StatusBadRequest {
			t.Fatalf("invalid review at %s returned %d", path, got)
		}
	}
}

func TestManagedHTTPSObservationRegistryEnrollmentPinsTheExactUID(t *testing.T) {
	f := newManagedHTTPSRuntimeFixture(t)
	config := f.workload.config.NativeAdmission.ManagedHTTPS
	config.ObservationRegistry = &assignmentObservationRegistry{ConfigMapUID: "not-a-uid"}
	if server, err := f.workload.openNativeWorkloadAdmission(f.config, nil); server != nil || err == nil || f.workload.managedHTTPS() != nil {
		t.Fatalf("accepted an invalid registry lifetime: %v", err)
	}
	config.ObservationRegistry.ConfigMapUID = "a7abf8c8-1683-462b-9ae2-738a0d031908"
	server, err := f.workload.openNativeWorkloadAdmission(f.config, nil)
	if err != nil || server == nil || f.workload.managedHTTPS() == nil || f.workload.managedHTTPS().registry == nil {
		t.Fatalf("registry enrollment failed: %v", err)
	}
	basis := kubeobserve.ManagedHTTPSTrafficBasis{
		ClusterID: "cluster", NamespaceUID: managedHTTPSFixtureNS, DeploymentUID: managedHTTPSFixtureWorkload, Revision: f.version,
	}
	address := kubeobserve.RouteReferenceAddress(f.scope.Address)
	address.AccountID = "different-account"
	err = f.workload.publishManagedHTTPSObservation(t.Context(), assignmentcontroller.ManagedHTTPSWorkload{
		Scope: f.scope, ComponentID: "app", Revision: f.version, Traffic: basis,
	}, kubeobserve.ManagedHTTPSObservation{AccessLogBinding: &kubeobserve.ManagedHTTPSAccessLogBinding{
		InstallationID: f.scope.InstallationID, ClusterID: basis.ClusterID, ComponentID: "app", Revision: f.version,
		Address: address, NamespaceUID: basis.NamespaceUID, DeploymentUID: basis.DeploymentUID,
	}}, func(context.Context, assignmentcontroller.ManagedHTTPSPlanOpening) error {
		t.Fatal("checked authority for a forged scope")
		return nil
	})
	if !errors.Is(err, workloadfence.ErrStale) {
		t.Fatalf("forged observation was not rejected at the publisher boundary: %v", err)
	}
}

func TestManagedHTTPSRuntimeExplicitCreateWitnessDoesNotRequireAPIServerAudit(t *testing.T) {
	f := newManagedHTTPSRuntimeFixture(t)
	config := f.workload.config.NativeAdmission.ManagedHTTPS
	config.AuditFile = ""
	config.CreateWitness = true
	server, err := f.workload.openNativeWorkloadAdmission(f.config, nil)
	if err != nil || server == nil || f.workload.managedHTTPS().guard.Audit().Read != nil {
		t.Fatalf("failed to enroll private create evidence: %v", err)
	}
	if _, err := f.workload.planManagedHTTPS(t.Context(), f.scope, "app", f.version); err != nil {
		t.Fatal(err)
	}
}

func TestManagedHTTPSRuntimeRequiresSelectedEvidenceAndProjectedWriter(t *testing.T) {
	for _, edit := range []struct {
		name string
		edit func(*managedHTTPSRuntimeFixture)
	}{
		{"ambiguous recovery", func(f *managedHTTPSRuntimeFixture) {
			f.workload.config.NativeAdmission.ManagedHTTPS.CreateWitness = true
		}},
		{"no evidence", func(f *managedHTTPSRuntimeFixture) {
			f.workload.config.NativeAdmission.ManagedHTTPS.AuditFile = ""
		}},
		{"wrong PKI", func(f *managedHTTPSRuntimeFixture) {
			f.workload.config.NativeAdmission.ManagedHTTPS.VaultPKIMount = "pki-system"
		}},
		{"wrong auth", func(f *managedHTTPSRuntimeFixture) {
			f.workload.config.NativeAdmission.ManagedHTTPS.VaultAuthMount = "/v1/auth/other"
		}},
		{"missing audit", func(f *managedHTTPSRuntimeFixture) {
			f.workload.config.NativeAdmission.ManagedHTTPS.AuditFile += "-absent"
		}},
		{"different Pod", func(f *managedHTTPSRuntimeFixture) { f.workload.tokenScope.podName = "replacement" }},
		{"different cert-manager lifetime", func(f *managedHTTPSRuntimeFixture) {
			f.workload.config.NativeAdmission.ManagedHTTPS.CertificateRequester.UID = managedHTTPSFixtureWriter
		}},
		{"static Kubernetes bearer", func(f *managedHTTPSRuntimeFixture) {
			f.workload.effectCredential = func(context.Context) (string, error) { return "fixture-static-token", nil }
		}},
		{"missing approved workload authority", func(f *managedHTTPSRuntimeFixture) {
			f.workload.embedded.local.preparation.deploymentApproval = nil
		}},
	} {
		t.Run(edit.name, func(t *testing.T) {
			f := newManagedHTTPSRuntimeFixture(t)
			edit.edit(f)
			if server, err := f.workload.openNativeWorkloadAdmission(f.config, nil); err == nil || server != nil || f.workload.managedHTTPS() != nil {
				t.Fatalf("incomplete managed HTTPS installation opened: %v", err)
			}
		})
	}
}

func TestManagedHTTPSRuntimeAdmitsAndReadsAuditForAnArmedWebResource(t *testing.T) {
	f := newManagedHTTPSRuntimeFixture(t)
	server, err := f.workload.openNativeWorkloadAdmission(f.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.workload.planManagedHTTPS(t.Context(), f.scope, "app", f.version)
	if err != nil {
		t.Fatal(err)
	}
	manifests, err := plan.Manifests()
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(manifests[0])
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(canonical, &object); err != nil || object["kind"] != "NetworkPolicy" {
		t.Fatalf("expected first network policy manifest: %v", err)
	}
	address := f.scope.Address
	metadata := object["metadata"].(map[string]any)
	deadline := time.Now().UTC().Add(5 * time.Second)
	const candidate = "a7abf8c8-1683-462b-9ae2-738a0d031909"
	const reviewUID = "a7abf8c8-1683-462b-9ae2-738a0d031910"
	attempt := kubeobserve.ManagedHTTPSCreateAttempt{
		InstallationID: f.scope.InstallationID, ClusterID: f.fence.Object.ClusterID, AccountID: address.AccountID,
		ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ComponentID: "app",
		NamespaceUID: f.fence.Object.NamespaceUID, DeploymentUID: f.fence.Object.UID, AuditID: managedHTTPSFixtureAudit,
		APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Resource: "networkpolicies", Namespace: address.AccountID,
		Name: metadata["name"].(string), BodySHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)), Revision: f.version, DispatchBefore: deadline,
	}
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	guard := f.workload.managedHTTPS().guard
	if _, err := guard.WriterCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	finish, err := guard.BeginCreate(ctx, attempt)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	stamp := time.Now().UTC().Format(time.RFC3339)
	metadata["uid"], metadata["creationTimestamp"], metadata["generation"] = candidate, stamp, 1
	metadata["managedFields"] = []map[string]any{{"manager": "Go-http-client", "apiVersion": attempt.APIVersion,
		"operation": "Update", "time": stamp, "fieldsType": "FieldsV1", "fieldsV1": map[string]any{
			"f:metadata": map[string]any{"f:annotations": map[string]any{}}, "f:spec": map[string]any{"f:podSelector": map[string]any{}},
		}}}
	actor := map[string]any{"username": "system:serviceaccount:prt-iori:iori-controller", "uid": managedHTTPSFixtureWriter,
		"groups": []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:prt-iori"},
		"extra": map[string][]string{"authentication.kubernetes.io/pod-name": {"iori-controller-fixture"},
			"authentication.kubernetes.io/pod-uid": {installationFixturePodUID}, "authentication.kubernetes.io/credential-id": {"JTI=" + managedHTTPSFixtureAudit}},
	}
	request := map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": map[string]any{
		"operation": "CREATE", "uid": reviewUID, "namespace": attempt.Namespace, "name": attempt.Name,
		"kind":     map[string]string{"group": "networking.k8s.io", "version": "v1", "kind": attempt.Kind},
		"resource": map[string]string{"group": "networking.k8s.io", "version": "v1", "resource": attempt.Resource},
		"options":  map[string]string{"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions"},
		"object":   object, "userInfo": actor,
	}}
	beforeAdmission := f.reads
	reply := managedHTTPSFixtureReview(t, server, nativeadmission.ManagedHTTPSCreatePath, marshalManagedHTTPSFixture(t, request))
	if f.reads-beforeAdmission != 2 {
		t.Fatalf("native admission made %d target reads, want an independent opening and closing read", f.reads-beforeAdmission)
	}
	var result struct {
		Response struct {
			Allowed          bool
			UID              string
			AuditAnnotations map[string]string
		} `json:"response"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &result) != nil ||
		!result.Response.Allowed || result.Response.UID != reviewUID || len(result.Response.AuditAnnotations) != 1 {
		t.Fatalf("armed request was refused: %s", reply.Body.String())
	}
	annotations := make(map[string]string)
	for key, value := range result.Response.AuditAnnotations {
		annotations[nativeadmission.ManagedHTTPSCreateWebhookName+"/"+key] = value
	}
	event := map[string]any{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "RequestResponse", "stage": "ResponseComplete", "verb": "create",
		"auditID": attempt.AuditID, "requestURI": "/apis/" + attempt.APIVersion + "/namespaces/" + attempt.Namespace + "/" + attempt.Resource,
		"user": actor, "objectRef": map[string]string{"apiGroup": "networking.k8s.io", "apiVersion": "v1", "resource": attempt.Resource,
			"namespace": attempt.Namespace, "name": attempt.Name, "uid": candidate},
		"requestReceivedTimestamp": time.Now().UTC().Add(-time.Second), "stageTimestamp": time.Now().UTC(), "annotations": annotations,
		"responseStatus": map[string]int{"code": http.StatusCreated}, "requestObject": json.RawMessage(canonical), "responseObject": object,
	}
	raw := marshalManagedHTTPSFixture(t, event)
	if err := os.WriteFile(f.workload.config.NativeAdmission.ManagedHTTPS.AuditFile, append(bytes.Clone(raw), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	finish()
	audit := guard.Audit()
	if got, err := audit.Read(ctx, attempt.AuditID, audit.Writer, audit.WriterUID); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("managed writer lost its confirmed native audit event: %v", err)
	}
}

func TestManagedHTTPSRuntimeUsesCurrentWebAssignmentAndNativePolicyFence(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(*managedHTTPSRuntimeFixture)
		want error
	}{
		{"current web", func(*managedHTTPSRuntimeFixture) {}, nil},
		{"stale revision", func(f *managedHTTPSRuntimeFixture) { f.version.Revision++ }, workloadfence.ErrStale},
		{"wrong project", func(f *managedHTTPSRuntimeFixture) { f.scope.Address.ProjectID = "other-project" }, workloadfence.ErrStale},
		{"closed effective policy", func(f *managedHTTPSRuntimeFixture) { f.target.TrustedBuildState.Mode = "closed" }, workloadfence.ErrDenied},
		{"different policy on open WAL fence", func(f *managedHTTPSRuntimeFixture) { f.fence.BaseAdmission.PolicyGeneration++ }, workloadfence.ErrUnavailable},
		{"different Namespace on open WAL fence", func(f *managedHTTPSRuntimeFixture) { f.fence.Object.NamespaceUID = managedHTTPSFixtureAudit }, workloadfence.ErrUnavailable},
		{"policy changes during read", func(f *managedHTTPSRuntimeFixture) {
			f.after = func(reads int) {
				if reads == 2 {
					f.target.TrustedBuildState.Generation++
				}
			}
		}, workloadfence.ErrStale},
		{"worker", func(f *managedHTTPSRuntimeFixture) {
			c := f.target.Current.Spec.Components[0]
			c.Kind, c.ContainerPort, c.ReadinessProbe = "worker", nil, nil
			sealManagedHTTPSFixtureSpec(t, f.target.Current)
		}, workloadfence.ErrDenied},
		{"explicit external route", func(f *managedHTTPSRuntimeFixture) {
			f.target.Current.Spec.Components[0].Route = &ioriv1.ExternalRef{Id: "external-route", Version: "1"}
			sealManagedHTTPSFixtureSpec(t, f.target.Current)
		}, workloadfence.ErrDenied},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newManagedHTTPSRuntimeFixture(t)
			row.edit(f)
			if _, err := f.workload.openNativeWorkloadAdmission(f.config, nil); err != nil {
				t.Fatal(err)
			}
			plan, err := f.workload.planManagedHTTPS(t.Context(), f.scope, "app", f.version)
			if !errors.Is(err, row.want) {
				t.Fatalf("managed HTTPS plan: %v, want %v", err, row.want)
			}
			if row.want == nil {
				namespace, issuer, signPath := plan.Issuer()
				if namespace != f.scope.Address.AccountID || !strings.HasSuffix(plan.Hostname(), ".prt-envoy.svc.cluster.local") ||
					issuer != "bao-"+strings.Split(plan.Hostname(), ".")[0] || signPath != "pki-managed-https/sign/"+namespace+"-"+strings.TrimPrefix(issuer, "bao-") {
					t.Fatal("route escaped the exact installed hostname or namespace")
				}
			} else if plan != nil {
				t.Fatal("non-current workload produced an issuable plan")
			}
		})
	}
}

func TestManagedHTTPSAuditRejectsDuplicateTerminalRecords(t *testing.T) {
	path := writeFile(t, protectedFixtureDir(t), "audit.jsonl", nil, 0600)
	read, err := openManagedHTTPSAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	const actor = "system:serviceaccount:prt-iori:iori-controller"
	raw := marshalManagedHTTPSFixture(t, map[string]any{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": managedHTTPSFixtureAudit,
		"stage": "ResponseComplete", "user": map[string]any{"username": actor, "uid": managedHTTPSFixtureWriter}, "requestReceivedTimestamp": time.Now().UTC()})
	if err := os.WriteFile(path, append(bytes.Clone(raw), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := read(t.Context(), managedHTTPSFixtureAudit, actor, managedHTTPSFixtureWriter); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("installed audit reader returned %v", err)
	}
	if err := os.WriteFile(path, bytes.Repeat(append(bytes.Clone(raw), '\n'), 2), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := read(t.Context(), managedHTTPSFixtureAudit, actor, managedHTTPSFixtureWriter); err == nil {
		t.Fatal("trusted audit source returned an ambiguous terminal event")
	}
}

func TestManagedHTTPSOptInKeepsTheExistingNativeSlotBinding(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	native := &assignmentNativeCreateAdmission{Listen: HTTPSListener{Address: ":8443"}}
	cfg.AccountTemplate.InstallationWorkload.NativeAdmission = native
	_, pin, err := loadControllerEndpoint(cfg.Iori.Connection, cfg.Timeout.Value())
	if err != nil {
		t.Fatal(err)
	}
	old, err := cfg.loadInstallationWorkload(t.Context(), pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(old.embedded.close)
	native.ManagedHTTPS = &assignmentManagedHTTPS{GatewayClass: kubeobserve.RouteReferenceObject{Name: "envoy", UID: managedHTTPSFixtureClass}}
	updated, err := cfg.loadInstallationWorkload(t.Context(), pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(updated.embedded.close)
	if old.embedded.pin.EmbeddedBinding != updated.embedded.pin.EmbeddedBinding || updated.config.NativeAdmission.ManagedHTTPS == nil {
		t.Fatal("HTTPS opt-in changed the existing native slot binding")
	}
}

func newManagedHTTPSRuntimeFixture(t *testing.T) *managedHTTPSRuntimeFixture {
	t.Helper()
	return newManagedHTTPSRuntimePortFixture(t, 8080)
}

func newManagedHTTPSRuntimePortFixture(t *testing.T, port int32) *managedHTTPSRuntimeFixture {
	t.Helper()
	const environment, application = "ien-0123456789abcdefg", "iap-0123456789abcdefg"
	address := fenceproof.Address{AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg", ApplicationID: application, EnvironmentID: environment}
	scope := ownercontrol.Scope{InstallationID: "installation", ControllerID: "controller", Address: address,
		Target: store.FenceTarget{Kind: "workloads", TargetID: "ordinary-workloads"}}
	_, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{scope.Target})
	f := &managedHTTPSRuntimeFixture{scope: scope, version: kubeobserve.ManagedHTTPSRevision{Generation: 1, Revision: 4, TargetsDigest: digest}}
	key := workloadfence.Key{InstallationID: scope.InstallationID, OwnerID: scope.Target.TargetID, TargetID: scope.Target.TargetID, Address: store.Address(address)}
	object := workloadfence.Object{ClusterID: "cluster", Namespace: address.AccountID, NamespaceUID: managedHTTPSFixtureNS,
		Name: address.EnvironmentID, UID: managedHTTPSFixtureWorkload}
	pair := workloadfence.Pair{Generation: f.version.Generation, Revision: f.version.Revision, TargetsDigest: digest}
	f.fence = workloadfence.Fence{Key: key, Object: object, Pair: pair, ControllerIdentity: scope.ControllerID, State: workloadfence.Open, Sequence: 3,
		InstalledAt: time.Now().Add(-time.Minute), BarrierExpiresAt: time.Now().Add(time.Minute), BarrierDigest: digest,
		Gate: "open-" + strings.Repeat("a", 64), LastCommand: "cmd-" + strings.Repeat("b", 64),
		BaseAdmission: &workloadfence.BaseAdmission{Key: key, Pair: pair, ControllerIdentity: scope.ControllerID, PolicyGeneration: 2}}
	f.target = &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 1, Revision: proto.Int64(4), Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		PlanState: "usable", ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: key.TargetID}}, ProtectedTargetsDigest: digest,
		Current: &ioriv1.SpecSnapshot{Revision: 4, Spec: &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
			ComponentId: "app", Kind: "web", Image: "registry.fixture.test/app@sha256:" + strings.Repeat("c", 64), ContainerPort: proto.Int32(port),
			ReadinessProbe: &ioriv1.Probe{Port: port, Path: "/ready"},
		}}}},
		TrustedBuildState: &ioriv1.TrustedBuildState{Mode: "base", Generation: 2, AssignmentGeneration: 1, RequiredPlatforms: []string{"linux/amd64"}},
		LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{ClusterId: object.ClusterID, Audience: "urn:iori:vault:workload",
			ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))},
	}
	sealManagedHTTPSFixtureSpec(t, f.target.Current)
	directory := protectedFixtureDir(t)
	cert, keyFile := writeInstallationCertificate(t, directory)
	audit := writeFile(t, directory, "audit.jsonl", nil, 0600)
	native := kubeobserve.WorkloadCreationReceipt{Object: object, ServiceAccountUID: managedHTTPSFixtureApp,
		AuditID: managedHTTPSFixtureAudit, Marker: "sha256:" + strings.Repeat("a", 64)}
	receipt := assignmentcontroller.InitialSlotReceipt{Version: 1, Scope: scope, ComponentID: "app", Generation: 1, Revision: 2,
		TargetsDigest: digest, Native: native}
	_ = writeFile(t, directory, environment+"-initial-slot-receipt.json", marshalManagedHTTPSFixture(t, receipt), 0600)
	f.config = assignmentControllerConfig{InstallationID: scope.InstallationID, StateDirectory: directory,
		Iori: assignmentControllerIori{ControllerID: scope.ControllerID, AccountID: "acc00000000000000001"}}
	profile := &assignmentNativeCreateAdmission{
		Listen: HTTPSListener{Address: ":8443", CertificateFile: cert, KeyFile: keyFile},
		ManagedHTTPS: &assignmentManagedHTTPS{GatewayClass: kubeobserve.RouteReferenceObject{Name: "envoy", UID: managedHTTPSFixtureClass},
			CertificateRequester: kubeobserve.RouteReferenceObject{Namespace: "prt-cert-manager", Name: "cert-manager", UID: managedHTTPSFixtureCert},
			ControllerName:       "gateway.envoyproxy.io/prt-envoy", EnvoyNamespace: "prt-envoy", ClusterDomain: "cluster.local",
			VaultOrigin: "https://openbao.prt-openbao.svc.cluster.local:8200", VaultPKIMount: "pki-managed-https", VaultAuthMount: "/v1/auth/k8s-managed-https",
			RouteCAFile: cert, AuditFile: audit}}
	kube := managedHTTPSFixtureKube(t, native, f.fence, port)
	local := &loadedAssignmentLocalPlan{profile: "ordinary", close: func() {}, preparation: &loadedWorkloadPlanPreparation{
		material: workloadplanapproval.MaterialConfig{VaultAudience: f.target.LiveWorkloadIdentity.Audience, ProfileDigest: digest},
	}}
	reader, err := kubeobserve.NewInstallationWorkloadFenceReader(kube)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.CloseIdleConnections)
	local.preparation.deploymentApproval = &assignmentDeploymentApproval{key: key, target: scope.Target, controller: scope.ControllerID,
		home: f.config.Iori.AccountID, cluster: object.ClusterID, component: "app", plans: local, kubernetes: reader,
		readInitialSlot: assignmentcontroller.JournalAccessAt(directory).ReadInitialSlotReceipt,
		targets: preparationTargetReader(func(_ context.Context, got string) (*ioriv1.ControllerTarget, error) {
			if got != environment {
				t.Fatalf("looked up a different Environment %s", got)
			}
			f.reads++
			if f.after != nil {
				f.after(f.reads)
			}
			return proto.CloneOf(f.target), nil
		}), journal: managedHTTPSFixtureJournal(func(_ context.Context, want workloadfence.Key, command string) (workloadfence.Snapshot, error) {
			if want != key || command != "" {
				t.Fatal("used the wrong workload fence")
			}
			return workloadfence.Snapshot{Fence: &f.fence, ReadAt: time.Now()}, nil
		})}
	binding := installationKubernetesTokenScope{issuer: installationFixtureIssuer, audience: installationFixtureAudience,
		namespace: "prt-iori", serviceAccount: "iori-controller", podName: "iori-controller-fixture", podUID: installationFixturePodUID}
	writer := installationAPITokenFixture(t, func(claims map[string]any) {
		claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = managedHTTPSFixtureWriter
		claims["jti"] = managedHTTPSFixtureAudit
	})
	f.workload = &loadedAssignmentInstallationWorkload{
		config:   assignmentControllerInstallationWorkload{ClusterID: object.ClusterID, NativeAdmission: profile},
		owner:    assignmentControllerOwner{EmbeddedWorkload: &assignmentEmbeddedWorkload{}},
		embedded: &loadedAssignmentEmbeddedWorkload{local: local}, tokenScope: binding, identity: kube,
		updates: newNativeUpdateRegistry(object.ClusterID, binding), effectCredential: func(context.Context) (string, error) { return writer, nil },
	}
	t.Cleanup(f.workload.embedded.close)
	return f
}

type managedHTTPSFixtureJournal func(context.Context, workloadfence.Key, string) (workloadfence.Snapshot, error)

func (read managedHTTPSFixtureJournal) Read(ctx context.Context, key workloadfence.Key, command string) (workloadfence.Snapshot, error) {
	return read(ctx, key, command)
}

func managedHTTPSFixtureKube(t *testing.T, native kubeobserve.WorkloadCreationReceipt, fence workloadfence.Fence, port int32) kubeobserve.ProfileIdentityConfig {
	t.Helper()
	object, app := native.Object, fence.Key.Address.ApplicationID
	const token = "fixture-read-credential"
	metadata := func(namespace, name, uid string) map[string]any {
		m := map[string]any{"name": name, "uid": uid, "resourceVersion": "21"}
		if namespace != "" {
			m["namespace"] = namespace
		}
		return m
	}
	serviceAccount := func(ns, name, uid string) map[string]any {
		return map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": metadata(ns, name, uid)}
	}
	ns := "/api/v1/namespaces/" + object.Namespace
	selector := map[string]string{assignmentWorkloadEnvironmentLabel: object.Name}
	deploymentMetadata := metadata(object.Namespace, object.Name, object.UID)
	deploymentMetadata["generation"], deploymentMetadata["labels"] = 2, selector
	deploymentMetadata["annotations"] = map[string]string{
		kubeobserve.WorkloadGateAnnotation: fence.Gate, kubeobserve.WorkloadCommandAnnotation: fence.LastCommand,
		kubeobserve.WorkloadSlotIntentAnnotation: native.Marker, kubeobserve.WorkloadSlotNamespaceUIDAnnotation: object.NamespaceUID,
		kubeobserve.WorkloadSlotServiceAccountUIDAnnotation: native.ServiceAccountUID,
	}
	objects := map[string]map[string]any{
		"/api/v1/namespaces/prt-cnpg": {"apiVersion": "v1", "kind": "Namespace",
			"metadata": metadata("", "prt-cnpg", databaseInstallationFixtureNamespaceUID), "status": map[string]string{"phase": "Active"}},
		"/api/v1/namespaces/prt-iori/serviceaccounts/iori-controller":      serviceAccount("prt-iori", "iori-controller", managedHTTPSFixtureWriter),
		"/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager": serviceAccount("prt-cert-manager", "cert-manager", managedHTTPSFixtureCert),
		ns + "/serviceaccounts/" + app:                                     serviceAccount(object.Namespace, app, native.ServiceAccountUID),
		ns:                                                                 {"apiVersion": "v1", "kind": "Namespace", "metadata": metadata("", object.Namespace, object.NamespaceUID), "status": map[string]string{"phase": "Active"}},
		"/apis/apps/v1/namespaces/" + object.Namespace + "/deployments/" + object.Name: {
			"apiVersion": "apps/v1", "kind": "Deployment", "metadata": deploymentMetadata,
			"spec": map[string]any{"replicas": 1, "selector": map[string]any{"matchLabels": selector}, "template": map[string]any{
				"metadata": map[string]any{"labels": selector}, "spec": map[string]any{"serviceAccountName": app, "containers": []any{map[string]any{
					"name": "app", "ports": []any{map[string]any{"containerPort": port, "protocol": "TCP"}},
					"readinessProbe": map[string]any{"httpGet": map[string]any{"path": "/ready", "port": port, "scheme": "HTTP"}},
				}}},
			}},
		},
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token || objects[r.URL.Path] == nil {
			t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(objects[r.URL.Path])
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return kubeobserve.ProfileIdentityConfig{ClusterID: object.ClusterID, Origin: server.URL, RootCAs: roots, Timeout: time.Second,
		Credentials: func(context.Context) (string, error) { return token, nil }}
}

func managedHTTPSFixtureReview(t *testing.T, server *http.Server, path string, raw []byte) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "https://admission.fixture.test"+path, bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	result := httptest.NewRecorder()
	server.Handler.ServeHTTP(result, request)
	return result
}

func sealManagedHTTPSFixtureSpec(t *testing.T, snapshot *ioriv1.SpecSnapshot) {
	t.Helper()
	normalized, err := spec.NormalizeV1(snapshot.Spec, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Spec, snapshot.SpecDigest, snapshot.NormalizationVersion = normalized.Spec, normalized.Digest, spec.Version3
	snapshot.ComponentFingerprints = []*ioriv1.ComponentFingerprint{{ComponentId: "app", Fingerprint: normalized.ComponentFingerprints["app"]}}
}

func marshalManagedHTTPSFixture(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestManagedHTTPSRuntimeUsesLockedControllerVolume(t *testing.T) {
	for _, mode := range []string{"enrolled", "omitted", "mismatched", "closed"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedHTTPSRuntimeFixture(t)
			f.config.StateVolume = protectedFixtureDir(t)
			if err := os.Chmod(f.config.StateVolume, 0770); err != nil {
				t.Fatal(err)
			}
			journal, err := assignmentcontroller.OpenJournalVolume(f.config.StateVolume)
			if err != nil {
				t.Fatal(err)
			}
			f.config.journal = journal
			f.config.StateDirectory = f.config.StateVolume + "/journal"
			if mode == "closed" {
				if err := journal.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				defer journal.Close()
			}
			switch mode {
			case "omitted":
				f.config.journal = nil
			case "mismatched":
				f.config.StateDirectory = protectedFixtureDir(t)
			}
			server, err := f.workload.openNativeWorkloadAdmission(f.config, nil)
			if mode == "enrolled" {
				if err != nil || server == nil || f.workload.managedHTTPS() == nil {
					t.Fatalf("open controller admission on a volume with fsGroup: %v", err)
				}
			} else if err == nil || server != nil || f.workload.managedHTTPS() != nil {
				t.Fatalf("%s journal accepted: %v", mode, err)
			}
		})
	}
}
