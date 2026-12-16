// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testopenbao"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	nativeLocalJoinInput = "IORI_D6_NATIVE_LOCAL_JOIN_INPUT_FILE"
	nativeJoinComponent  = "app"
	nativeJoinProfile    = "profile-11"
	nativeJoinIssuer     = "https://kaname.test/federation"
	nativeJoinSubjectID  = "sva00000000000000001"
)

type nativeDeploymentLocalInput struct {
	ClusterID            string            `json:"clusterId"`
	AccountID            string            `json:"accountId"`
	ProjectID            string            `json:"projectId"`
	ApplicationID        string            `json:"applicationId"`
	EnvironmentID        string            `json:"environmentId"`
	NamespaceUID         string            `json:"namespaceUid"`
	ServiceAccountUID    string            `json:"serviceAccountUid"`
	DeploymentUID        string            `json:"deploymentUid"`
	SelectorLabels       map[string]string `json:"selectorLabels"`
	ConfigID             string            `json:"configId"`
	ConfigVersion        int64             `json:"configVersion"`
	AssignmentGeneration int64             `json:"assignmentGeneration"`
	SpecRevision         int64             `json:"specRevision"`
}

// TestNativeDeploymentProjectionPostgresLocalJoin exercises the stock plan
// material and renderer against the same live OpenBao and restricted PostgreSQL
// roles throughout. Public Kubernetes metadata is replayed over loopback.
func TestNativeDeploymentProjectionPostgresLocalJoin(t *testing.T) {
	path := os.Getenv(nativeLocalJoinInput)
	if path == "" {
		t.Skip("requires public Deployment pins in " + nativeLocalJoinInput)
	}
	input := readNativeDeploymentLocalInput(t, path)
	address := store.Address{AccountID: input.AccountID, ProjectID: input.ProjectID,
		ApplicationID: input.ApplicationID, EnvironmentID: input.EnvironmentID}
	projection := openNativeDeploymentProjection(t, testopenbao.Config{
		Issuer: nativeJoinIssuer, Audience: nativeDeploymentVaultAudience, ServiceAccountID: nativeJoinSubjectID,
		Target: vaultkv.Target{AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
			EnvironmentID: address.EnvironmentID, Kind: vaultkv.KindConfig, ResourceID: input.ConfigID, Version: input.ConfigVersion},
	})
	key := workloadfence.Key{InstallationID: projection.key.InstallationID, OwnerID: "effect-a", Address: address, TargetID: "initial-workload"}
	sources := openNativeDeploymentLocalSources(t, input)
	carrier := sources.images.Host() + "/iori/launch-init@" + sources.manifestDigest
	renderer, err := deploymentrender.New(deploymentrender.Config{
		Key: key, Object: workloadfence.Object{ClusterID: input.ClusterID, Namespace: input.AccountID, NamespaceUID: input.NamespaceUID,
			Name: input.EnvironmentID, UID: input.DeploymentUID},
		ServiceAccountUID: input.ServiceAccountUID, ComponentID: nativeJoinComponent, ImageSource: sources.images,
		CarrierImage: carrier, RuntimeClassName: "iori-native-workload", ReadOnlyRootFilesystem: true,
		Labels: input.SelectorLabels, RunAsUser: 1000, RunAsGroup: 1000,
	})
	if err != nil {
		t.Fatal("cannot configure the stock Deployment renderer", err)
	}
	target := nativeDeploymentLocalTarget(t, input, key.TargetID, sources.images.Host()+"/iori/worker@"+sources.manifestDigest)
	factory, err := workloadplanapproval.NewMaterialFactory(workloadplanapproval.MaterialConfig{
		Key: key, Identity: kubeobserve.ProfileIdentityQuery{ClusterID: input.ClusterID, AccountID: input.AccountID,
			ApplicationID: input.ApplicationID, NamespaceUID: kubeobserve.UID(input.NamespaceUID), ServiceAccountUID: kubeobserve.UID(input.ServiceAccountUID)},
		ComponentID: nativeJoinComponent, ProfileID: nativeJoinProfile, ProfileDigest: projection.key.ProfileDigest,
		SubjectID: projection.key.SubjectID, ClientID: "native-local-join", KanameOrigin: "https://kaname.test",
		SubjectTokenAudience: "urn:iori:workload", FederationTokenAudience: nativeJoinIssuer, VaultAudience: nativeDeploymentVaultAudience,
		Vault: projection.bao.Endpoint, OwnerOrigin: sources.origin, OwnerCA: sources.ca,
		OwnerCADigest: fmt.Sprintf("sha256:%x", sha256.Sum256(sources.ca)), Renderer: renderer, Reader: sources.identities,
	})
	if err != nil {
		t.Fatal("cannot configure the stock protected material factory", err)
	}
	plan, configMap, err := factory.Prepare(t.Context(), target, nil)
	if err != nil || len(plan.Render) != 1 || plan.Render[0].VaultKVVersion != 1 {
		t.Fatal("cannot prepare the exact managed Config binding", err)
	}
	dataPath := plan.Render[0].VaultDataPath
	plan.ACLDigest = measureNativeDeploymentPlanACL(t, projection, dataPath)
	sources.serveMaterial(t, configMap)
	if matched, err := factory.Verify(t.Context(), &plan); err != nil || !matched {
		t.Fatal("prepared plan did not match the sealed local material and public identities", err)
	}
	first, _, err := renderer.RenderBaselineLaunch(t.Context(), key, target, &plan)
	if err != nil {
		t.Fatal("stock renderer rejected the plan with the measured ACL", err)
	}

	readback := nativeDeploymentPlanRoundTrip(t, projection, key, plan)
	if readback.ProfileDigest != projection.key.ProfileDigest || readback.ACLDigest != plan.ACLDigest ||
		len(readback.Render) != 1 || readback.Render[0].VaultDataPath != dataPath || readback.Render[0].VaultKVVersion != 1 {
		t.Fatal("the PostgreSQL record does not select the same profile, ACL and physical Config version")
	}
	if matched, err := factory.Verify(t.Context(), readback); err != nil || !matched {
		t.Fatal("the PostgreSQL plan does not verify against the same protected material", err)
	}
	change, launch, err := renderer.RenderBaselineLaunch(t.Context(), key, target, readback)
	if err != nil || !launch.IsDeployment(input.EnvironmentID, input.DeploymentUID) ||
		change.Replicas != first.Replicas || !bytes.Equal(change.Template, first.Template) {
		t.Fatal("the PostgreSQL plan does not reproduce the pinned Deployment", err)
	}
	measureNativeDeploymentPlanACL(t, projection, readback.Render[0].VaultDataPath)
	if _, err := projection.reader.ReadVerified(t.Context(), projection.key,
		[]vaultgrant.ACLProfile{{Path: dataPath, Capability: "create"}}); !errors.Is(err, ErrProjectionNotReady) {
		t.Fatal("the native OpenBao ACL must deny writes to the approved read-only Config binding", err)
	}
	projection.verifyCurrent(t)
	t.Logf("local join verified OpenBao ACL %s at revision %d, PostgreSQL Plan and the rendered Deployment", plan.ACLDigest, projection.measured.Number)
}

func readNativeDeploymentLocalInput(t *testing.T, path string) nativeDeploymentLocalInput {
	t.Helper()
	if !filepath.IsAbs(path) {
		t.Fatal("native local join input must be an absolute trusted file path")
	}
	raw, err := trustedfile.Read(path, 16<<10, false)
	if err != nil {
		t.Fatal("cannot read public native local join pins", err)
	}
	var input nativeDeploymentLocalInput
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF ||
		!jwsv1.ValidID(input.ClusterID) || !jwsv1.ValidID(input.AccountID) || !jwsv1.ValidID(input.ProjectID) ||
		!jwsv1.ValidApplicationID(input.ApplicationID) || !jwsv1.ValidEnvironmentID(input.EnvironmentID) ||
		!jwsv1.ValidJTI(input.NamespaceUID) || !jwsv1.ValidJTI(input.ServiceAccountUID) || !jwsv1.ValidJTI(input.DeploymentUID) ||
		len(input.SelectorLabels) == 0 || input.ConfigVersion < 1 || input.AssignmentGeneration < 1 || input.SpecRevision < 1 {
		t.Fatal("invalid public identity, Config binding or assignment scope in native local join input")
	}
	return input
}

func nativeDeploymentLocalTarget(t *testing.T, input nativeDeploymentLocalInput, targetID, image string) *ioriv1.ControllerTarget {
	t.Helper()
	fence := store.FenceTarget{Kind: "workloads", TargetID: targetID}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{fence})
	if !ok {
		t.Fatal("cannot derive the exact protected inventory")
	}
	declaration := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: nativeJoinComponent, Kind: "worker", Image: image, Replicas: proto.Int32(1),
		Bindings: []*ioriv1.EnvBinding{{Kind: "config", EnvName: "MODE", Key: "mode",
			Ref: &ioriv1.ExternalRef{Id: input.ConfigID, Version: strconv.FormatInt(input.ConfigVersion, 10)}}},
	}}}
	normalized, err := spec.NormalizeV1(declaration, spec.Version3)
	if err != nil {
		t.Fatal("cannot normalize the local Config declaration", err)
	}
	return &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: input.AssignmentGeneration, Revision: proto.Int64(input.SpecRevision),
			Address: &ioriv1.EnvironmentAddress{AccountId: input.AccountID, ProjectId: input.ProjectID,
				ApplicationId: input.ApplicationID, EnvironmentId: input.EnvironmentID}},
		PlanState: "usable", ProtectedTargetsDigest: digest, ProtectedTargets: []*ioriv1.FenceTarget{{Kind: fence.Kind, TargetId: fence.TargetID}},
		Current: &ioriv1.SpecSnapshot{Revision: input.SpecRevision, Spec: normalized.Spec, SpecDigest: normalized.Digest, NormalizationVersion: spec.Version3},
	}
}

func measureNativeDeploymentPlanACL(t *testing.T, projection nativeDeploymentProjection, path string) string {
	t.Helper()
	measured, err := projection.reader.ReadVerified(t.Context(), projection.key, []vaultgrant.ACLProfile{{Path: path, Capability: "read"}})
	if err != nil || measured != projection.measured {
		t.Fatal("the exact Plan Config path is missing from the measured native ACL", err)
	}
	return measured.Digest
}

func nativeDeploymentPlanRoundTrip(t *testing.T, projection nativeDeploymentProjection, key workloadfence.Key,
	plan effectreadback.WorkloadPlan,
) *effectreadback.WorkloadPlan {
	t.Helper()
	database := projection.database
	const login = "iori_native_deployment_join_login"
	const runtime = "iori_workload_plan_runtime"
	execJournalSQL(t, database, `DO $group$
		BEGIN
			PERFORM pg_advisory_xact_lock(20261205075400);
			IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_workload_plan_runtime') THEN
				CREATE ROLE iori_workload_plan_runtime NOLOGIN;
			END IF;
		EXCEPTION WHEN duplicate_object OR unique_violation THEN
			-- Another fixture database may provision the same cluster role.
			NULL;
		END
	$group$`)
	execJournalSQL(t, database, "CREATE ROLE "+login+" LOGIN IN ROLE "+runtime)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := database.Exec(ctx, "DROP ROLE "+login); err != nil {
			t.Error(err)
		}
	})
	migration, err := os.ReadFile("../../deploy/postgresql/20261205075400_workload_plans.sql")
	if err != nil {
		t.Fatal("cannot read the approved Plan schema", err)
	}
	execJournalSQL(t, database, string(migration), pgx.QueryExecModeSimpleProtocol)
	execJournalSQL(t, database, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO "+runtime)
	config := database.Config()
	config.ConnConfig.User = login
	open := func() *workloadplans.PostgresStore {
		t.Helper()
		plans, err := workloadplans.OpenPostgresStore(t.Context(), config, projection.wal)
		if err != nil {
			t.Fatal("cannot open the PostgreSQL Plan store under its restricted login", err)
		}
		t.Cleanup(plans.Close)
		return plans
	}
	writer, reader := open(), open()
	record, err := effectreadback.NewWorkloadPlanApproval(key.InstallationID, plan)
	if err != nil {
		t.Fatal("the rendered Plan does not meet the approved Plan contract", err)
	}
	confirmations := projection.wal.confirmations.Load()
	saved, err := writer.PutApprovedWorkloadPlan(t.Context(), record)
	if err != nil || saved.ApprovedAt.IsZero() || projection.wal.confirmations.Load() == confirmations ||
		saved.Selection != record.Selection || !bytes.Equal(saved.Data, record.Data) {
		t.Fatal("the Plan write did not confirm the exact durable PostgreSQL record", err)
	}
	found, err := reader.FindApprovedWorkloadPlan(t.Context(), record.Selection)
	if err != nil || found == nil || found.Selection != saved.Selection || !found.ApprovedAt.Equal(saved.ApprovedAt) ||
		!bytes.Equal(found.Data, saved.Data) {
		t.Fatal("the independent connection did not read the exact approved PostgreSQL Plan", err)
	}
	decoded, err := effectreadback.DecodeApprovedWorkloadPlanSnapshot(record.Selection, *found)
	if err != nil || decoded == nil || decoded.SnapshotID == "" {
		t.Fatal("cannot decode the durable approved Plan", err)
	}
	return decoded
}

type nativeDeploymentLocalSources struct {
	mux            *http.ServeMux
	origin         string
	ca             []byte
	manifestDigest string
	images         *registry.OCIBackend
	identities     *kubeobserve.ProfileIdentityReader
}

func openNativeDeploymentLocalSources(t *testing.T, input nativeDeploymentLocalInput) nativeDeploymentLocalSources {
	t.Helper()
	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	const configType = "application/vnd.oci.image.config.v1+json"
	config := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]},"config":{"Entrypoint":["/bin/sh"],"Cmd":["-c","sleep 30"]}}`)
	configDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(config))
	manifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[]}`,
		manifestType, configType, configDigest, len(config)))
	manifestDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(manifest))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/iori/worker/manifests/"+manifestDigest, serveNativeJoinObject(manifestType, manifest))
	mux.HandleFunc("GET /v2/iori/worker/blobs/"+configDigest, serveNativeJoinObject(configType, config))
	mux.HandleFunc("GET /v2/iori/launch-init/manifests/"+manifestDigest, serveNativeJoinObject(manifestType, manifest))
	mux.HandleFunc("GET /v2/iori/launch-init/blobs/"+configDigest, serveNativeJoinObject(configType, config))
	namespacePath := "/api/v1/namespaces/" + input.AccountID
	namespace := []byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":%q,"uid":%q,"resourceVersion":"1"},"status":{"phase":"Active"}}`,
		input.AccountID, input.NamespaceUID))
	serviceAccount := []byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":%q,"namespace":%q,"uid":%q,"resourceVersion":"2"}}`,
		input.ApplicationID, input.AccountID, input.ServiceAccountUID))
	mux.HandleFunc("GET "+namespacePath, serveNativeJoinObject("application/json", namespace))
	mux.HandleFunc("GET "+namespacePath+"/serviceaccounts/"+input.ApplicationID, serveNativeJoinObject("application/json", serviceAccount))
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	images, err := registry.NewOCIBackend(registry.OCIConfig{Origin: server.URL, RootCAs: roots})
	if err != nil {
		t.Fatal("cannot configure the stock OCI reader for local fixture metadata", err)
	}
	t.Cleanup(images.Close)
	identities, err := kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{
		ClusterID: input.ClusterID, Origin: server.URL, RootCAs: roots, Timeout: 3 * time.Second,
		Credentials: func(context.Context) (string, error) { return "public-native-join-fixture", nil },
	})
	if err != nil {
		t.Fatal("cannot configure the stock reader of local public identity metadata", err)
	}
	return nativeDeploymentLocalSources{mux: mux, origin: server.URL, manifestDigest: manifestDigest, images: images, identities: identities,
		ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}
}

func (s nativeDeploymentLocalSources) serveMaterial(t *testing.T, configMap workloadplanapproval.DeliveryConfigMap) {
	t.Helper()
	raw, err := json.Marshal(struct {
		APIVersion string            `json:"apiVersion"`
		Kind       string            `json:"kind"`
		Metadata   map[string]string `json:"metadata"`
		Immutable  bool              `json:"immutable"`
		Data       map[string]string `json:"data"`
	}{APIVersion: configMap.APIVersion, Kind: configMap.Kind, Immutable: configMap.Immutable, Data: configMap.Data,
		Metadata: map[string]string{"namespace": configMap.Metadata.Namespace, "name": configMap.Metadata.Name,
			"uid": "native-local-join-config", "resourceVersion": "3"}})
	if err != nil {
		t.Fatal("cannot encode sealed delivery material for the local reader", err)
	}
	s.mux.HandleFunc("GET /api/v1/namespaces/"+configMap.Metadata.Namespace+"/configmaps/"+configMap.Metadata.Name,
		serveNativeJoinObject("application/json", raw))
}

func serveNativeJoinObject(contentType string, raw []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(raw)
	}
}
