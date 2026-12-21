// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

type vaultProjectionOwnerConfig struct {
	Version                  int                        `json:"version"`
	InstallationID           string                     `json:"installationId"`
	Timeout                  Duration                   `json:"timeout"`
	Database                 Database                   `json:"database"`
	WAL                      WALConfig                  `json:"wal"`
	Authority                ReadOwner                  `json:"candidateAuthority"`
	Runtime                  *ReadOwner                 `json:"runtimeBindingAuthority,omitempty"`
	DatabaseOwner            *ReadOwner                 `json:"databaseBindingAuthority,omitempty"`
	DatabasePreparationOwner *ReadOwner                 `json:"databasePreparationAuthority,omitempty"`
	Vault                    projectionOwnerVault       `json:"vault"`
	Proof                    *projectionOwnerProof      `json:"proof,omitempty"`
	CatalogFile              string                     `json:"catalogFile,omitempty"`
	HumanPrimaryClientIDFile string                     `json:"humanPrimaryClientIdFile,omitempty"`
	Workloads                []projectionWorkloadSlot   `json:"workloads,omitempty"`
	NativeWorkloads          *projectionNativeWorkloads `json:"nativeWorkloads,omitempty"`
	nativeKeyHistory         *nativeWorkloadKeyHistory
}

type projectionOwnerVault struct {
	Origin                  string                             `json:"origin"`
	Namespace               string                             `json:"namespace"`
	KVMount                 string                             `json:"kvMount"`
	DatabaseKVMounts        []string                           `json:"databaseKvMounts,omitempty"`
	CAFile                  string                             `json:"caFile"`
	MetadataTokenFile       string                             `json:"metadataTokenFile"`
	ProfileReadTokenFile    string                             `json:"profileReadTokenFile"`
	ProfileDigest           string                             `json:"profileDigest"`
	Profile                 vaultprojection.VaultOAuthProfile  `json:"profile"`
	OpenBao                 *vaultprojection.OpenBaoJWTProfile `json:"openBao,omitempty"`
	OpenBaoCertificateAuth  *openBaoProjectionCertificateAuth  `json:"openBaoCertificateAuth,omitempty"`
	OpenBaoReadbackFile     string                             `json:"openBaoReadbackFile,omitempty"`
	OpenBaoReadbackSubjects []string                           `json:"openBaoReadbackSubjects,omitempty"`
	SubjectEntityIDs        map[string]string                  `json:"subjectEntityIds"`
	subjectAliasIDs         map[string]string
	workloadOpenBao         *vaultprojection.OpenBaoJWTProfile
	workloadClients         map[string]string
	retiredWorkloadClients  map[string][]string
}

type projectionOwnerProof struct {
	ControllerObservation   bool                          `json:"controllerObservation,omitempty"`
	Listen                  ControllerListener            `json:"listen"`
	Audience                string                        `json:"audience"`
	Callers                 []string                      `json:"callers"`
	SigningKey              VaultMetadataKey              `json:"signingKey"`
	WorkloadCallers         []string                      `json:"workloadCallers,omitempty"`
	PlanPolicyCaller        string                        `json:"planPolicyCallerUri,omitempty"`
	RuntimePlanPolicyCaller string                        `json:"runtimePlanPolicyCallerUri,omitempty"`
	ScopedObservation       *scopedVaultProjectionOwner   `json:"scopedObservation,omitempty"`
	ProjectionMetadata      *vaultProjectionMetadataOwner `json:"projectionMetadata,omitempty"`
	NativeJobs              *proxyNativeJobPlanConfig     `json:"nativeJobs,omitempty"`
}

// OpenVaultProjectionProofOwner opens only the read-only service and its
// dedicated database role. It never initiates native Vault changes.
func OpenVaultProjectionProofOwner(ctx context.Context, path string) (*http.Server, func(), error) {
	return openVaultProjectionProof(ctx, path, false)
}

// OpenProxyVaultProof never opens a native metadata reader. A misconfigured
// proxy fails before it can read a bootstrap receipt or an OpenBao key.
func OpenProxyVaultProof(ctx context.Context, path string) (*http.Server, func(), error) {
	return openVaultProjectionProof(ctx, path, true)
}

func openVaultProjectionProof(ctx context.Context, path string, proxy bool) (*http.Server, func(), error) {
	cfg, err := loadVaultProjectionConfig(path, proxy)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Proof == nil || cfg.CatalogFile != "" {
		return nil, nil, errors.New("Vault proof owner requires only a proof listener configuration")
	}
	proof := cfg.Proof
	if proof.ProjectionMetadata != nil && (proof.ScopedObservation != nil || len(proof.WorkloadCallers) == 0 ||
		len(cfg.Workloads) != 1 || cfg.Workloads[0].Deployment == nil || cfg.Workloads[0].Job != nil) {
		return nil, nil, errors.New("Vault projection metadata requires the stock listener and one exact Deployment workload slot")
	}
	if proof.ScopedObservation == nil && (len(proof.Callers)+len(proof.WorkloadCallers) == 0 && proof.PlanPolicyCaller == "" ||
		(len(proof.Callers) == 0 && (proof.Audience != "" || proof.SigningKey != (VaultMetadataKey{}) || cfg.Authority != (ReadOwner{}))) ||
		(len(proof.WorkloadCallers) == 0 && len(cfg.Workloads) != 0) || (len(proof.WorkloadCallers) != 0 && len(cfg.Workloads) != 1)) {
		return nil, nil, errors.New("Vault projection proof owner must pin its configured readers and exact workload slot")
	}
	for _, peer := range proof.WorkloadCallers {
		if slices.Contains(proof.Callers, peer) {
			return nil, nil, errors.New("Vault user and workload projection proofs require separate caller identities")
		}
	}
	server, err := ownerListener(proof.Listen, "Vault projection proof owner", cfg.Timeout.Value())
	if err != nil {
		return nil, nil, err
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	var scoped *installedScopedVaultProjection
	if proof.ScopedObservation != nil {
		if proof.NativeJobs != nil {
			return nil, nil, errors.New("native Job plans require the installed projection proof listener")
		}
		scoped, err = cfg.loadScopedProjectionOwner(ctx, server)
		if err != nil {
			return nil, nil, err
		}
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, err
	}
	wal, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		return nil, nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	journal, err := vaultprojection.OpenPostgresReader(startup, database, wal)
	if err != nil {
		return nil, nil, err
	}
	reader, closeReader, err := cfg.openProofReader(journal, nil)
	if err != nil {
		journal.Close()
		return nil, nil, err
	}
	closeOwner := func() { journal.Close(); closeReader() }
	if scoped != nil {
		server.Handler, err = scoped.handler(reader)
		if err != nil {
			closeOwner()
			return nil, nil, err
		}
		return server, closeOwner, nil
	}
	handler, closeUpstreams, err := cfg.openProofHandlers(ctx, reader, journal, &server.TLSConfig.Certificates[0])
	if err != nil {
		closeOwner()
		return nil, nil, err
	}
	if proof.NativeJobs != nil {
		if err := refreshJobPlanServer(server.TLSConfig, proof.Listen); err != nil {
			closeUpstreams()
			closeOwner()
			return nil, nil, err
		}
	}
	server.Handler = handler
	return server, func() { closeUpstreams(); closeOwner() }, nil
}

func (c vaultProjectionOwnerConfig) openProofHandlers(ctx context.Context, reader *vaultprojection.Reader,
	journal vaultprojection.AppliedJournal, listener *tls.Certificate,
) (http.Handler, func(), error) {
	proof := c.Proof
	reserved := append(slices.Clone(proof.Callers), proof.WorkloadCallers...)
	var planCallers []string
	if proof.PlanPolicyCaller != "" {
		planCallers = append(planCallers, proof.PlanPolicyCaller)
	}
	if proof.RuntimePlanPolicyCaller != "" {
		planCallers = append(planCallers, proof.RuntimePlanPolicyCaller)
	}
	reserved = append(reserved, planCallers...)
	mux := http.NewServeMux()
	var actorTransport *ownerhttp.Config
	if len(proof.Callers) != 0 {
		transport, err := c.candidateAuthorityTransport(reserved)
		if err != nil {
			return nil, nil, err
		}
		actorTransport = &transport
		handler, err := c.openActorProof(reader, transport, reserved)
		if err != nil {
			return nil, nil, err
		}
		mux.Handle("/", handler)
	}
	if proof.PlanPolicyCaller != "" {
		read := func(ctx context.Context, plan *effectreadback.WorkloadPlan) (vaultprojection.WorkloadPlanPolicyEvidence, error) {
			return c.readNativePlanPolicy(ctx, journal, reserved, actorTransport, listener, plan)
		}
		// Reserve time for the mTLS exchange and the failure reply within the
		// caller's overall deadline. Each upstream keeps c.Timeout.
		const policyBudget = vaultprojection.WorkloadPlanPolicyTimeout - time.Second
		if proof.NativeJobs != nil {
			controllerSPKI, err := databaseProjectedPin(proof.NativeJobs.ControllerSPKIFile)
			if err != nil {
				return nil, nil, errors.New("native Job plan authority requires the controller public key pin")
			}
			deliverySPKI, err := databaseProjectedPin(proof.NativeJobs.DeliveryReaderSPKIFile)
			if err != nil || proof.RuntimePlanPolicyCaller != installationProxyInternalURI {
				return nil, nil, errors.New("native Job ACL readback requires the pinned internal proxy reader")
			}
			handler, err := vaultprojection.NewInstalledWorkloadPlanPolicyHandler(c.InstallationID, planCallers,
				policyBudget, installationControllerProxyURI, controllerSPKI, read,
				vaultprojection.NativeJobPolicyPeer{URI: installationProxyInternalURI, SPKISHA256: deliverySPKI})
			if err != nil {
				return nil, nil, err
			}
			mux.Handle(vaultprojection.WorkloadPlanPolicyPath, handler)
			if listener == nil || listener.Leaf == nil || !ownerhttp.MatchesPeerURI(listener.Leaf, installationProxyServerURI) {
				return nil, nil, errors.New("native Job observations require the installed proxy listener")
			}
			return c.attachNativeJobPlans(ctx, mux, controllerSPKI, sha256.Sum256(listener.Leaf.RawSubjectPublicKeyInfo), read)
		}
		handler, err := vaultprojection.NewWorkloadPlanPolicyHandler(c.InstallationID, planCallers, policyBudget, read)
		if err != nil {
			return nil, nil, err
		}
		mux.Handle(vaultprojection.WorkloadPlanPolicyPath, handler)
		return mux, func() {}, nil
	}
	if proof.NativeJobs != nil {
		return nil, nil, errors.New("native Job plans require installed policy readback")
	}
	if len(proof.WorkloadCallers) == 0 {
		if c.Runtime != nil {
			return nil, nil, errors.New("Vault runtime binding authority requires an installed workload slot")
		}
		return mux, func() {}, nil
	}
	w := c.Workloads[0]
	var metadata *installedVaultProjectionMetadata
	if proof.ProjectionMetadata != nil {
		var err error
		metadata, err = c.loadProjectionMetadataClients(ctx, w)
		if err != nil {
			return nil, nil, err
		}
	}
	slots, closeSlots, err := c.openWorkloadSlots(ctx, reserved, actorTransport, listener, metadata, nil)
	if err != nil {
		return nil, nil, err
	}
	var source *vaultprojection.WorkloadReader
	if metadata != nil {
		source, err = vaultprojection.NewWorkloadReaderWithProjectionMetadata(slots[0], reader, metadata.lifecycle, metadata.plans)
	} else {
		source, err = vaultprojection.NewWorkloadReader(slots[0], reader)
	}
	if err != nil {
		closeSlots()
		return nil, nil, err
	}
	jobTarget := ""
	if w.Job != nil {
		jobTarget = w.TargetID
	}
	handler, err := workloadfederation.NewWorkloadProjectionHandler(workloadfederation.WorkloadProjectionHandlerConfig{
		InstallationID: c.InstallationID, ClusterID: w.ClusterID, JobTargetID: jobTarget, Vault: c.projectionConfig().Endpoint,
		Callers: proof.WorkloadCallers, Timeout: c.Timeout.Value(),
	}, source)
	if err != nil {
		closeSlots()
		return nil, nil, err
	}
	mux.Handle(workloadfederation.WorkloadProjectionPath, handler)
	return mux, closeSlots, nil
}

func (c vaultProjectionOwnerConfig) openActorProof(reader *vaultprojection.Reader, transport ownerhttp.Config, reserved []string) (http.Handler, error) {
	candidate, err := vaultgrant.NewProjectionAuthorityClient(transport)
	if err != nil {
		return nil, err
	}
	var candidates vaultgrant.ProjectionCandidateSource = candidate
	if c.projectionConfig().HumanPolicies {
		humanTransport, err := c.humanProjectionTransport(transport, reserved)
		if err != nil {
			return nil, err
		}
		human, err := vaultgrant.NewProjectionAuthorityClient(humanTransport)
		if err != nil {
			return nil, err
		}
		candidates = projectionCandidateSourceBySubject{defaultSource: candidate, humanSource: human}
	}
	proof := c.Proof
	key, err := loadEd25519SigningKey(proof.SigningKey.SeedFile, true)
	if err != nil {
		return nil, errors.New("Vault projection proof requires a protected Ed25519 PKCS#8 PEM key or 32-byte raw seed")
	}
	defer clear(key)
	return vaultgrant.NewProtectedProjectionHandler(vaultgrant.ProtectedProjectionHandlerConfig{
		InstallationID: c.InstallationID, ProfileDigest: c.Vault.ProfileDigest, Audience: proof.Audience,
		Callers: proof.Callers, SigningKey: vaultgrant.SigningKey{Issuer: proof.SigningKey.Issuer, KeyID: proof.SigningKey.KeyID, Key: key},
	}, candidates, reader)
}

type projectionCandidateSourceBySubject struct {
	defaultSource vaultgrant.ProjectionCandidateSource
	humanSource   vaultgrant.ProjectionCandidateSource
}

func (s projectionCandidateSourceBySubject) ReadCandidate(ctx context.Context, request vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
	if strings.HasPrefix(request.Scope.SubjectID, "user:") {
		return s.humanSource.ReadCandidate(ctx, request)
	}
	return s.defaultSource.ReadCandidate(ctx, request)
}

// WatchVaultProjectionWakeups keeps the optional human scheduler connected.
// Its caller also runs periodic reconciliation independently of this connection.
func WatchVaultProjectionWakeups(ctx context.Context, path string, wakeups chan<- struct{}) {
	for ctx.Err() == nil {
		if err := watchVaultProjectionWakeups(ctx, path, wakeups); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func watchVaultProjectionWakeups(ctx context.Context, path string, wakeups chan<- struct{}) error {
	cfg, err := loadVaultProjectionOwner(path)
	if err != nil || cfg.HumanPrimaryClientIDFile == "" {
		return err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return err
	}
	wal, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		return err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	journal, err := vaultprojection.OpenPostgresJournal(startup, database, wal)
	cancel()
	if err != nil {
		return err
	}
	defer journal.Close()
	return journal.WatchHumanWakeups(ctx, wakeups)
}

type vaultProjectionPass uint8

const (
	projectionCompletePass vaultProjectionPass = iota
	projectionStaticPass
	projectionHumanPass
	projectionWorkloadPass
)

// VaultProjectionReconcilePasses opens the background controller's pass functions.
// A dynamic installation gives the human and workload inventories separate writers.
// Each pass reopens its configuration and inventories before applying any policy.
func VaultProjectionReconcilePasses(path string) (catalog, human func(context.Context) error, err error) {
	cfg, err := loadVaultProjectionWriter(path)
	if err != nil {
		return nil, nil, err
	}
	if !cfg.projectionConfig().HumanPolicies {
		return func(ctx context.Context) error {
			return reconcileVaultProjection(ctx, path, projectionStaticPass, nil)
		}, nil, nil
	}
	if cfg.NativeWorkloads == nil {
		return nil, nil, errors.New("dynamic human Vault projection requires native workload discovery")
	}
	var previous vaultprojection.HumanCatalogOrder
	return func(ctx context.Context) error {
			return reconcileVaultProjection(ctx, path, projectionWorkloadPass, nil)
		}, func(ctx context.Context) error {
			return reconcileVaultProjection(ctx, path, projectionHumanPass, &previous)
		}, nil
}

// ReconcileVaultProjection applies one complete catalog from the external
// provisioner. Failure for one identity leaves its proof closed and the pass
// continues for the other declared identities.
func ReconcileVaultProjection(ctx context.Context, path string, previous *vaultprojection.HumanCatalogOrder) error {
	return reconcileVaultProjection(ctx, path, projectionCompletePass, previous)
}

func loadVaultProjectionWriter(path string) (vaultProjectionOwnerConfig, error) {
	cfg, err := loadVaultProjectionOwner(path)
	if err != nil {
		return cfg, err
	}
	if cfg.Proof != nil || cfg.CatalogFile == "" {
		return cfg, errors.New("Vault projection writer requires a candidate catalog and no proof listener")
	}
	return cfg, nil
}

func (pass vaultProjectionPass) accepts(cfg vaultProjectionOwnerConfig) bool {
	switch pass {
	case projectionCompletePass:
		return true
	case projectionStaticPass:
		return !cfg.projectionConfig().HumanPolicies
	case projectionHumanPass, projectionWorkloadPass:
		return cfg.projectionConfig().HumanPolicies && cfg.HumanPrimaryClientIDFile != "" && cfg.NativeWorkloads != nil
	}
	return false
}

func reconcileVaultProjection(ctx context.Context, path string, pass vaultProjectionPass, previous *vaultprojection.HumanCatalogOrder) error {
	cfg, err := loadVaultProjectionWriter(path)
	if err != nil {
		return err
	}
	if !pass.accepts(cfg) {
		return errors.New("Vault projection configuration differs from the controller's reconciliation mode")
	}
	var catalog vaultprojection.Catalog
	raw, err := readMaterial(cfg.CatalogFile, 1<<20, false)
	if err != nil {
		return errors.New("could not read the Vault projection candidate catalog")
	}
	if err := decodeStrictJSON(raw, &catalog, "Vault projection candidate catalog"); err != nil {
		return err
	}
	if cfg.projectionConfig().HumanPolicies && (catalog.Version != 1 || catalog.Subjects == nil || len(catalog.Subjects) != 0) {
		return errors.New("dynamic human Vault projection requires a closed static catalog")
	}
	candidateTransport, err := cfg.candidateAuthorityTransport(nil)
	if err != nil {
		return err
	}
	var slots []*vaultprojection.WorkloadSlot
	if pass != projectionHumanPass {
		// Use this pass's native discovery for the catalog, the writer and the key-history check.
		var closeSlots func()
		slots, closeSlots, err = cfg.openWorkloadSlots(ctx, nil, &candidateTransport, nil, nil, nil)
		if err != nil {
			return fmt.Errorf("discover Vault workload slots: %w", err)
		}
		defer closeSlots()
	}
	source, err := cfg.writerCatalog(ctx, pass, catalog, candidateTransport)
	if err != nil {
		return err
	}
	installed, desired, err := cfg.writerInventory(source, slots)
	if err != nil {
		return fmt.Errorf("select Vault projection sources: %w", err)
	}
	if err := pass.verifyInventory(installed, source); err != nil {
		return err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return err
	}
	wal, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		return err
	}
	native, err := cfg.openNative()
	if err != nil {
		return err
	}
	defer native.Close()
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	journal, err := vaultprojection.OpenPostgresJournal(startup, database, wal)
	cancel()
	if err != nil {
		return fmt.Errorf("open Vault projection journal: %w", err)
	}
	defer journal.Close()
	writer, err := vaultprojection.NewReconciler(installed, journal, native, desired)
	if err != nil {
		return fmt.Errorf("configure Vault projection writer: %w", err)
	}
	source.PrioritizeNewHumanScopes(previous)
	if err := writer.ReconcileCatalog(ctx, source); err != nil {
		return fmt.Errorf("reconcile Vault projection catalog: %w", err)
	}
	return nil
}

func (c vaultProjectionOwnerConfig) writerCatalog(ctx context.Context, pass vaultProjectionPass, catalog vaultprojection.Catalog,
	candidate ownerhttp.Config,
) (*vaultprojection.CatalogSource, error) {
	config := c.projectionConfig()
	transport := candidate
	dynamicHuman := config.HumanPolicies && pass != projectionWorkloadPass
	if dynamicHuman {
		var err error
		transport, err = c.humanProjectionTransport(candidate, nil)
		if err != nil {
			return nil, err
		}
	}
	authority, err := vaultgrant.NewProjectionAuthorityClient(transport)
	if err != nil {
		return nil, err
	}
	if pass == projectionWorkloadPass {
		return vaultprojection.NewCatalogSource(config, catalog, c.Vault.SubjectEntityIDs, authority, nil, nil)
	}
	pending, err := vaultgrant.NewPendingProjectionClient(transport)
	if err != nil {
		return nil, err
	}
	published, err := vaultgrant.NewPublishedProjectionClient(transport)
	if err != nil {
		return nil, err
	}
	if dynamicHuman {
		primary, err := readMaterial(c.HumanPrimaryClientIDFile, 1024, false)
		if err != nil {
			return nil, errors.New("could not read the enrolled human primary OAuth client ID")
		}
		human, err := vaultgrant.NewHumanProjectionClient(transport)
		if err != nil {
			return nil, err
		}
		source, err := vaultprojection.NewHumanCatalogSource(ctx, config, string(bytes.TrimSpace(primary)),
			c.Vault.OpenBao.HumanTokenPolicies.ClientID, human, authority, pending, published)
		if err != nil {
			return nil, fmt.Errorf("read human Vault projection catalog: %w", err)
		}
		return source, nil
	}
	projects, err := vaultgrant.NewProjectProjectionClient(transport)
	if err != nil {
		return nil, err
	}
	return vaultprojection.NewCatalogSource(config, catalog, c.Vault.SubjectEntityIDs, authority, pending, published, projects)
}

// ReconcileCatalog combines the declared keys and the current workload keys.
// Check both inputs before any split pass can open the policy writer.
func (pass vaultProjectionPass) verifyInventory(config vaultprojection.Config, source *vaultprojection.CatalogSource) error {
	switch pass {
	case projectionHumanPass:
		if len(config.WorkloadClients) != 0 || len(config.RetiredWorkloadClients) != 0 {
			return vaultprojection.ErrProjectionUnavailable
		}
		for _, key := range source.Keys() {
			if vaultprojection.OpenBaoHumanPolicyName(key.InstallationID, key.SubjectID) == "" {
				return vaultprojection.ErrProjectionUnavailable
			}
		}
	case projectionWorkloadPass:
		if len(source.Keys()) != 0 {
			return vaultprojection.ErrProjectionUnavailable
		}
		// NewReconciler validates that all current and retired workload keys are
		// service accounts and that the native policy names cannot overlap.
	}
	return nil
}

func (c vaultProjectionOwnerConfig) writerInventory(source *vaultprojection.CatalogSource,
	slots []*vaultprojection.WorkloadSlot,
) (vaultprojection.Config, vaultprojection.DesiredSource, error) {
	config := c.projectionConfig()
	var desired vaultprojection.DesiredSource = source
	if len(slots) != 0 {
		inventory, err := vaultprojection.NewWorkloadInventory(source, slots...)
		if err != nil {
			return vaultprojection.Config{}, nil, err
		}
		desired = inventory
	}
	if c.nativeKeyHistory != nil && len(config.WorkloadClients) != 0 {
		c.nativeKeyHistory.base = desired
		desired = c.nativeKeyHistory
	}
	return config, desired, nil
}

func loadVaultProjectionOwner(path string) (vaultProjectionOwnerConfig, error) {
	return loadVaultProjectionConfig(path, false)
}

func loadVaultProjectionConfig(path string, proxy bool) (vaultProjectionOwnerConfig, error) {
	var cfg vaultProjectionOwnerConfig
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return cfg, errors.New("could not read trusted Vault projection owner configuration")
	}
	defer clear(raw)
	if err := decodeStrictJSON(raw, &cfg, "Vault projection owner configuration"); err != nil {
		return cfg, err
	}
	if proxy && (cfg.Proof == nil || !cfg.Proof.ControllerObservation) {
		return cfg, errors.New("proxy requires Vault proof observation by the infrastructure controller")
	}
	if cfg.Proof != nil && cfg.Proof.NativeJobs != nil {
		if err := cfg.installedJobProfileReferences().resolve(raw); err != nil {
			return cfg, err
		}
	}
	if cfg.Version != 1 || cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > 3*time.Second {
		return cfg, errors.New("Vault projection owner requires version 1 and a timeout up to 3s")
	}
	if cfg.NativeWorkloads != nil && len(cfg.Workloads) != 0 {
		return cfg, errors.New("native workload discovery requires a profile without static workloads")
	}
	if cfg.DatabasePreparationOwner != nil && (len(cfg.Vault.DatabaseKVMounts) == 0 ||
		(cfg.NativeWorkloads == nil && !slices.ContainsFunc(cfg.Workloads, usesManagedDeploymentACL))) {
		return cfg, errors.New("Vault database preparation requires managed workload slots and pinned database mounts")
	}
	if proof := cfg.Proof; proof != nil {
		runtime := proof.RuntimePlanPolicyCaller
		if runtime != "" && (!ownerhttp.ValidPeerURI(runtime) || proof.PlanPolicyCaller == "" ||
			runtime == proof.PlanPolicyCaller || (slices.Contains(proof.Callers, runtime) &&
			!(runtime == installationProxyInternalURI && proof.PlanPolicyCaller == installationControllerProxyURI))) {
			return cfg, errors.New("runtime workload policy requires a separate read-only caller")
		}
		if (cfg.NativeWorkloads != nil) != (proof.PlanPolicyCaller != "") ||
			(proof.PlanPolicyCaller != "" && (!ownerhttp.ValidPeerURI(proof.PlanPolicyCaller) ||
				proof.ScopedObservation != nil || len(proof.WorkloadCallers) != 0 || slices.Contains(proof.Callers, proof.PlanPolicyCaller) ||
				cfg.Runtime == nil || (!proof.ControllerObservation && cfg.Vault.OpenBaoCertificateAuth == nil))) {
			return cfg, errors.New("native workload proof requires a dedicated plan reader and OpenBao certificate authentication")
		}
	}
	if cfg.NativeWorkloads != nil {
		if err := cfg.NativeWorkloads.Registry.validateBearerMaterial(append(cfg.nativeRegistryMaterialFiles(), path)...); err != nil {
			return cfg, err
		}
	}
	if cfg.Proof != nil && cfg.Proof.ControllerObservation {
		if err := cfg.loadControllerProofAudience(); err != nil {
			return cfg, err
		}
	} else if err := cfg.loadOpenBaoReadback(); err != nil {
		return cfg, err
	}
	human := cfg.Vault.OpenBao != nil && cfg.Vault.OpenBao.HumanTokenPolicies != nil
	if human && cfg.Vault.OpenBaoCertificateAuth == nil {
		return cfg, errors.New("dynamic human Vault projection requires OpenBao certificate authentication")
	}
	if (cfg.HumanPrimaryClientIDFile != "") != (human && cfg.Proof == nil) {
		return cfg, errors.New("only the dynamic human Vault projection writer requires the primary OAuth client ID file")
	}
	return cfg, nil
}

func (c vaultProjectionOwnerConfig) readNativePlanPolicy(ctx context.Context, journal vaultprojection.AppliedJournal,
	reserved []string, actors *ownerhttp.Config, listener *tls.Certificate, plan *effectreadback.WorkloadPlan,
) (vaultprojection.WorkloadPlanPolicyEvidence, error) {
	if plan == nil || c.NativeWorkloads == nil {
		return vaultprojection.WorkloadPlanPolicyEvidence{}, vaultprojection.ErrProjectionUnavailable
	}
	address := plan.Scope.Address
	app := vaultgrant.NativeWorkloadApplication{
		AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
	}
	slots, closeSlots, err := c.openWorkloadSlots(ctx, reserved, actors, listener, nil, &app)
	if err != nil {
		return vaultprojection.WorkloadPlanPolicyEvidence{}, vaultprojection.ErrProjectionUnavailable
	}
	defer closeSlots()
	inventory, err := vaultprojection.NewWorkloadInventory(nil, slots...)
	if err != nil || c.nativeKeyHistory == nil {
		return vaultprojection.WorkloadPlanPolicyEvidence{}, vaultprojection.ErrProjectionUnavailable
	}
	reader, closeReader, err := c.openProofReader(journal, &app)
	if err != nil {
		return vaultprojection.WorkloadPlanPolicyEvidence{}, vaultprojection.ErrProjectionUnavailable
	}
	defer closeReader()
	return inventory.ReadManagedPlanPolicy(ctx, reader, c.nativeKeyHistory.readInventory, plan)
}

func (c vaultProjectionOwnerConfig) candidateAuthorityTransport(reserved []string) (ownerhttp.Config, error) {
	return c.projectionAuthorityTransport(c.Authority, reserved)
}

// The installed API authorizes dynamic human and workload reads by component.
// Independent candidate and runtime clients still require distinct credentials.
func (c vaultProjectionOwnerConfig) humanProjectionTransport(candidate ownerhttp.Config, reserved []string) (ownerhttp.Config, error) {
	if c.Proof != nil && c.Proof.ControllerObservation && c.NativeWorkloads == nil && c.Runtime == nil &&
		candidate.Origin == cnpgKindWriterFenceOrigin && candidate.PeerURI == cnpgKindWriterFenceServer &&
		candidate.ClientCertificate.Leaf != nil && ownerhttp.MatchesPeerURI(candidate.ClientCertificate.Leaf, apiruntime.WorkloadObservationCaller) {
		return candidate, nil
	}
	if c.NativeWorkloads == nil || c.Runtime == nil || !exactHTTPSOrigin(c.Runtime.Origin) ||
		c.Runtime.Origin != candidate.Origin || c.Runtime.PeerURI != candidate.PeerURI || c.Runtime.Origin == c.Vault.Origin {
		return ownerhttp.Config{}, errors.New("human Vault projection requires the native runtime identity at the pinned API")
	}
	runtime, err := c.projectionAuthorityTransport(*c.Runtime, reserved)
	if err != nil {
		return ownerhttp.Config{}, err
	}
	if err := componentRouteIdentities([]string{candidate.PeerURI, c.WAL.Owner.PeerURI}, []vaultRouteIdentity{
		{&candidate.ClientCertificate, x509.ExtKeyUsageClientAuth},
		{&runtime.ClientCertificate, x509.ExtKeyUsageClientAuth},
	}, candidate, runtime); err != nil {
		return ownerhttp.Config{}, err
	}
	return runtime, nil
}

func (c vaultProjectionOwnerConfig) projectionAuthorityTransport(owner ReadOwner, reserved []string) (ownerhttp.Config, error) {
	walTrust, err := c.WAL.Owner.TLS.Load()
	if err != nil {
		return ownerhttp.Config{}, errors.New("cannot load Vault projection WAL identity")
	}
	walCert := walTrust.Certificates[0]
	if walCert.Leaf == nil || len(walCert.Leaf.URIs) != 1 || !ownerhttp.ValidPeerURI(walCert.Leaf.URIs[0].String()) ||
		c.WAL.Owner.PeerURI == owner.PeerURI {
		return ownerhttp.Config{}, errors.New("Vault projection requires independent candidate authority and WAL peers")
	}
	return loadWorkloadOwnerTransport(owner, c.Timeout.Value(), append(slices.Clone(reserved), walCert.Leaf.URIs[0].String())...)
}

func (c *vaultProjectionOwnerConfig) openWorkloadSlots(ctx context.Context, reserved []string, actors *ownerhttp.Config, listener *tls.Certificate,
	metadata *installedVaultProjectionMetadata, app *vaultgrant.NativeWorkloadApplication,
) ([]*vaultprojection.WorkloadSlot, func(), error) {
	if len(c.Workloads) == 0 && c.NativeWorkloads == nil {
		if c.Runtime != nil || c.DatabaseOwner != nil || c.DatabasePreparationOwner != nil || len(c.Vault.DatabaseKVMounts) != 0 {
			return nil, nil, errors.New("Vault binding authorities and database mounts require an installed workload slot")
		}
		return nil, func() {}, nil
	}
	if c.Runtime == nil || !exactHTTPSOrigin(c.Runtime.Origin) || c.Runtime.Origin == c.Vault.Origin {
		return nil, nil, errors.New("Vault workload slots require a pinned Iori runtime binding authority")
	}
	peers := append(slices.Clone(reserved), c.WAL.Owner.PeerURI, c.Runtime.PeerURI)
	transport, err := c.projectionAuthorityTransport(*c.Runtime, peers)
	if err != nil {
		return nil, nil, err
	}
	walTrust, err := c.WAL.Owner.TLS.Load()
	if err != nil {
		return nil, nil, errors.New("cannot load Vault workload projection WAL identity")
	}
	wal := ownerhttp.Config{Origin: c.WAL.Owner.Origin, PeerURI: c.WAL.Owner.PeerURI, ClientCertificate: walTrust.Certificates[0], RootCAs: walTrust.RootCAs}
	if wal.PeerURI == installationProxyServerURI && !installedProxyEndpoint(wal.Origin, wal.PeerURI, installationProxyWALOrigin) {
		return nil, nil, errors.New("installed projection requires the proxy WAL endpoint")
	}
	owners := []ownerhttp.Config{transport, wal}
	identities := []vaultRouteIdentity{
		{&transport.ClientCertificate, x509.ExtKeyUsageClientAuth},
		{&wal.ClientCertificate, x509.ExtKeyUsageClientAuth},
	}
	if listener != nil {
		identities = append(identities, vaultRouteIdentity{listener, x509.ExtKeyUsageServerAuth})
	}
	if actors != nil {
		owners = append(owners, *actors)
		if !slices.Contains(peers, actors.PeerURI) {
			peers = append(peers, actors.PeerURI)
		}
		identities = append(identities, vaultRouteIdentity{&actors.ClientCertificate, x509.ExtKeyUsageClientAuth})
	}
	var database, preparation vaultprojection.DatabaseBindingAuthority
	if len(c.Vault.DatabaseKVMounts) != 0 {
		managed := c.NativeWorkloads != nil || slices.ContainsFunc(c.Workloads, usesManagedDeploymentACL)
		sealed := c.NativeWorkloads == nil && slices.ContainsFunc(c.Workloads, func(slot projectionWorkloadSlot) bool {
			return !usesManagedDeploymentACL(slot)
		})
		if (managed && c.DatabasePreparationOwner == nil) || (sealed && c.DatabaseOwner == nil) {
			return nil, nil, errors.New("Vault database mounts require pinned authorities for the enabled workload roles")
		}
	} else if c.DatabaseOwner != nil || c.DatabasePreparationOwner != nil {
		return nil, nil, errors.New("Vault database authorities require pinned database mounts")
	}
	var dbServer ownerhttp.Config
	for _, role := range []struct {
		source *ReadOwner
		client *vaultprojection.DatabaseBindingAuthority
	}{{c.DatabaseOwner, &database}, {c.DatabasePreparationOwner, &preparation}} {
		if role.source == nil {
			continue
		}
		owner := *role.source
		if !exactHTTPSOrigin(owner.Origin) || owner.Origin == c.Runtime.Origin || owner.Origin == c.Authority.Origin || owner.Origin == c.Vault.Origin {
			return nil, nil, errors.New("Vault database bindings require an independent owner origin")
		}
		sharedServer := owner.Origin == dbServer.Origin && owner.PeerURI == dbServer.PeerURI
		if !sharedServer {
			if owner.Origin == dbServer.Origin || slices.Contains(peers, owner.PeerURI) {
				return nil, nil, errors.New("Vault database roles must pin the same server or distinct endpoints")
			}
			peers = append(peers, owner.PeerURI)
		}
		dbTransport, err := c.projectionAuthorityTransport(owner, peers)
		if err != nil {
			return nil, nil, err
		}
		if sharedServer && !dbTransport.RootCAs.Equal(dbServer.RootCAs) {
			return nil, nil, errors.New("Vault database roles must use the same trust for their shared server")
		}
		dbServer = dbTransport
		owners = append(owners, dbTransport)
		identities = append(identities, vaultRouteIdentity{&dbTransport.ClientCertificate, x509.ExtKeyUsageClientAuth})
		*role.client, err = referencemeta.NewDatabaseWorkloadClient(referencemeta.DatabaseWorkloadConfig{
			InstallationID: c.InstallationID, Vault: c.projectionConfig().Endpoint, Mounts: c.Vault.DatabaseKVMounts, Owner: dbTransport, EnvironmentScoped: true,
		})
		if err != nil {
			return nil, nil, err
		}
	}
	if err := componentRouteIdentities(peers, identities, owners...); err != nil {
		return nil, nil, err
	}
	bindings, err := vaultgrant.NewRuntimeBindingClient(transport)
	if err != nil {
		return nil, nil, err
	}
	if c.NativeWorkloads != nil {
		return c.openNativeWorkloadSlots(ctx, transport, bindings, preparation, peers, identities, owners, app)
	}
	slots := make([]*vaultprojection.WorkloadSlot, 0, len(c.Workloads))
	var closers []func()
	closeSlots := func() {
		for _, closeSlot := range closers {
			closeSlot()
		}
	}
	for _, w := range c.Workloads {
		authority := database
		if usesManagedDeploymentACL(w) {
			authority = preparation
		}
		slot, closeSlot, err := c.openWorkloadSlot(w, bindings, authority, transport, peers, identities, metadata)
		if err != nil {
			closeSlots()
			return nil, nil, err
		}
		closers = append(closers, closeSlot)
		slots = append(slots, slot)
	}
	return slots, closeSlots, nil
}

func (c vaultProjectionOwnerConfig) projectionConfig() vaultprojection.Config {
	return vaultprojection.Config{InstallationID: c.InstallationID, ProfileDigest: c.Vault.ProfileDigest,
		Endpoint:       vaultkv.Endpoint{Origin: c.Vault.Origin, Namespace: c.Vault.Namespace, KVMount: c.Vault.KVMount, AuthMode: vaultkv.AuthProtectedOAuth},
		DatabaseMounts: c.Vault.DatabaseKVMounts, WorkloadClients: c.Vault.workloadClients, RetiredWorkloadClients: c.Vault.retiredWorkloadClients,
		HumanPolicies: (c.Proof != nil && c.Proof.ControllerObservation) || (c.Vault.OpenBao != nil && c.Vault.OpenBao.HumanTokenPolicies != nil)}
}

func (c vaultProjectionOwnerConfig) openNative() (*vaultprojection.VaultMetadataClient, error) {
	return c.openNativeWithSessions(nil)
}

func (c vaultProjectionOwnerConfig) openNativeWithSessions(sessions *vaultprojection.OpenBaoCertificateSessions) (*vaultprojection.VaultMetadataClient, error) {
	if c.Proof != nil && c.Proof.ControllerObservation {
		return nil, vaultprojection.ErrProjectionUnavailable
	}
	profile := c.projectionConfig()
	ca, err := LoadRoots(c.Vault.CAFile)
	if err != nil {
		return nil, errors.New("cannot load Vault projection upstream CA")
	}
	config := vaultprojection.VaultMetadataConfig{
		Endpoint: profile.Endpoint, DatabaseMounts: profile.DatabaseMounts, RootCAs: ca, Timeout: c.Timeout.Value(), CertificateSessions: sessions,
		InstallationID: profile.InstallationID, ProfileDigest: profile.ProfileDigest, Profile: c.Vault.Profile, OpenBao: c.Vault.OpenBao,
		OpenBaoWorkload: c.Vault.workloadOpenBao, WorkloadClients: profile.WorkloadClients, RetiredWorkloadClients: profile.RetiredWorkloadClients,
		SubjectEntityIDs: c.Vault.SubjectEntityIDs, SubjectAliasIDs: c.Vault.subjectAliasIDs,
	}
	if c.Vault.OpenBaoCertificateAuth != nil {
		config.CertificateAuth, err = c.loadOpenBaoProjectionCertificateAuth()
		if err != nil {
			return nil, err
		}
		return vaultprojection.NewVaultMetadataClient(config)
	}
	metadataToken, err := readMaterial(c.Vault.MetadataTokenFile, 16<<10, true)
	defer clear(metadataToken)
	if err != nil {
		return nil, errors.New("cannot load Vault projection metadata token")
	}
	profileToken, err := readMaterial(c.Vault.ProfileReadTokenFile, 16<<10, true)
	defer clear(profileToken)
	if err != nil {
		return nil, errors.New("cannot load Vault authentication configuration read token")
	}
	config.Token, config.ProfileReadToken = string(bytes.TrimSpace(metadataToken)), string(bytes.TrimSpace(profileToken))
	return vaultprojection.NewVaultMetadataClient(config)
}
