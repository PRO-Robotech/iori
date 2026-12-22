// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/applicationpublish"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics"
	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/envwithdrawal"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/regproof"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/workloadusage"
)

type RuntimeConfig struct {
	EmptyControllerCatalog    bool                              `json:"emptyControllerCatalog,omitempty"`
	ControllerDiscoveryPeers  []string                          `json:"controllerDiscoveryPeers,omitempty"`
	ControllerProfilesFile    string                            `json:"controllerProfilesFile"`
	ControllerEnrollmentFiles []string                          `json:"controllerEnrollmentFiles,omitempty"`
	KanameIssuer              string                            `json:"kanameIssuer"`
	PublicKaname              KanameAdmission                   `json:"publicKaname"`
	PublicPortalClientIDFile  string                            `json:"publicPortalClientIdFile,omitempty"`
	PrivateKaname             KanameAdmission                   `json:"privateKaname"`
	KanameAuthorities         *KanameAuthorities                `json:"kanameAuthorities,omitempty"`
	Registration              RegistrationConfig                `json:"registration"`
	WorkloadEnrollment        *workloadEnrollmentConfig         `json:"workloadEnrollment,omitempty"`
	ImagePipeline             *imagePipelineConfig              `json:"imagePipeline,omitempty"`
	AssignmentProof           AssignmentProof                   `json:"assignmentProof"`
	TrustedBuildTransition    *TrustedBuildTransition           `json:"trustedBuildTransition,omitempty"`
	ScopedObservation         *scopedObservationAPIConfig       `json:"scopedObservation,omitempty"`
	DatabaseRequests          []apiruntime.DatabaseRequestOffer `json:"databaseRequests,omitempty"`
	DatabaseOrderStatus       *databaseOrderStatusConfig        `json:"databaseOrderStatus,omitempty"`
	DatabaseMigration         *databaseMigrationConfig          `json:"databaseMigration,omitempty"`
	Victoria                  *victoriaConfig                   `json:"victoria,omitempty"`
	ApplicationMetrics        *applicationMetricsConfig         `json:"applicationMetrics,omitempty"`
	WorkloadUsage             *workloadUsageConfig              `json:"workloadUsage,omitempty"`
	EnvironmentWithdrawal     *environmentWithdrawalConfig      `json:"environmentWithdrawal,omitempty"`
	IngressLogs               *ingressLogsConfig                `json:"ingressLogs,omitempty"`
	WorkloadLogs              *ingressLogsConfig                `json:"workloadLogs,omitempty"`
}

type applicationMetricsConfig struct {
	QueryRangeURL string `json:"queryRangeUrl"`
	Database      bool   `json:"database,omitempty"`
	TLS           MTLS   `json:"tls"`
}

type workloadUsageConfig struct {
	QueryURL  string               `json:"queryUrl"`
	ClusterID string               `json:"clusterId"`
	Source    workloadusage.Source `json:"source,omitempty"`
	TLS       MTLS                 `json:"tls"`
}

type environmentWithdrawalConfig struct {
	PermitSeedFile        string `json:"permitSeedFile,omitempty"`
	ReceiptPublicKey      string `json:"receiptPublicKey,omitempty"`
	PermitCertificateFile string `json:"permitCertificateFile,omitempty"`
	PermitKeyFile         string `json:"permitKeyFile,omitempty"`
	IssuerCAFile          string `json:"issuerCaFile,omitempty"`
}

func (c environmentWithdrawalConfig) load(installation string, login *CLILoginConfig) (*service.EnvironmentWithdrawalConfig, error) {
	if c.PermitCertificateFile != "" || c.PermitKeyFile != "" || c.IssuerCAFile != "" {
		if c.PermitSeedFile != "" || c.ReceiptPublicKey != "" || login == nil || login.Registration == nil ||
			login.Registration.Kaname.EnrollmentReceipt == "" {
			return nil, errors.New("environment withdrawal requires the installed registration enrollment and its certificate profile")
		}
		clientID, err := login.Registration.Kaname.oauthClientID()
		if err != nil {
			return nil, err
		}
		installed, err := envwithdrawal.NewInstalledAuthority(c.PermitCertificateFile, c.PermitKeyFile, c.IssuerCAFile, clientID,
			func(path string, secret bool) ([]byte, error) { return readMaterial(path, 8<<10, secret) })
		if err != nil {
			return nil, err
		}
		return &service.EnvironmentWithdrawalConfig{Installation: installation, Installed: installed}, nil
	}
	permit, err := loadEd25519SigningKey(c.PermitSeedFile, true)
	if err != nil {
		return nil, err
	}
	receipt, err := decodeProofKey(c.ReceiptPublicKey)
	if err != nil {
		return nil, err
	}
	return &service.EnvironmentWithdrawalConfig{Installation: installation, PermitSigningKey: permit, ReceiptVerificationKey: receipt}, nil
}

func (c applicationMetricsConfig) load() (*appmetrics.Client, error) {
	return appmetrics.NewReloading(c.QueryRangeURL, c.TLS.Load)
}

type ingressLogsConfig struct {
	QueryURL string `json:"queryUrl"`
	TLS      MTLS   `json:"tls"`
}

func (c ingressLogsConfig) load() (*ingresslogs.Client, error) {
	return ingresslogs.NewReloading(c.QueryURL, c.TLS.Load)
}

func (c ingressLogsConfig) loadWorkload() (*ingresslogs.Client, error) {
	return ingresslogs.NewWorkloadReloading(c.QueryURL, c.TLS.Load)
}

type KanameAdmission struct {
	IntrospectionURL      string                   `json:"introspectionUrl"`
	IAMAddress            string                   `json:"iamAddress"`
	Audience              string                   `json:"audience"`
	PortalClientID        string                   `json:"portalClientId"`
	ServiceAccountClients map[string]string        `json:"serviceAccountClients"`
	TLS                   MTLS                     `json:"tls"`
	SessionRevocation     *KanameSessionRevocation `json:"sessionRevocation,omitempty"`
	Timeout               Duration                 `json:"timeout"`
}

// KanameSessionRevocation names the owner endpoint and client identity for
// session revocation checks.
type KanameSessionRevocation struct {
	Address string `json:"address"`
	TLS     MTLS   `json:"tls"`
}

func (c *KanameSessionRevocation) configure(admission *access.KanameConfig) error {
	if c == nil {
		return nil
	}
	if c.Address == "" {
		return errors.New("sessionRevocation requires an explicit gRPC address")
	}
	credentials, err := c.TLS.Load()
	if err != nil {
		return fmt.Errorf("load sessionRevocation TLS: %w", err)
	}
	admission.RevocationAddress = c.Address
	admission.RevocationTLSConfig = credentials
	return nil
}

func (c KanameAdmission) load(issuer string) (access.KanameConfig, error) {
	credentials, err := c.TLS.Load()
	if err != nil {
		return access.KanameConfig{}, err
	}
	admission := access.KanameConfig{
		IntrospectionURL: c.IntrospectionURL, IAMAddress: c.IAMAddress,
		Issuer: issuer, Audience: c.Audience, PortalClientID: c.PortalClientID,
		ServiceAccountClients: c.ServiceAccountClients, TLSConfig: credentials, Timeout: c.Timeout.Value(),
	}
	if err := c.SessionRevocation.configure(&admission); err != nil {
		return access.KanameConfig{}, err
	}
	return admission, nil
}

type RegistrationConfig struct {
	NativeOnly      bool              `json:"nativeOnly,omitempty"`
	CatalogRevision string            `json:"catalogRevision"`
	ModelRevision   string            `json:"modelRevision"`
	ModelDigest     string            `json:"modelDigest"`
	Audience        string            `json:"audience"`
	Provisioners    []Provisioner     `json:"provisioners"`
	Keys            []RegistrationKey `json:"keys"`
}

type imagePipelineConfig struct {
	Registry          string `json:"registry"`
	PublisherClientCA string `json:"publisherClientCaFile"`
}

type workloadEnrollmentConfig struct {
	ClusterID        string `json:"clusterId"`
	VaultAudience    string `json:"vaultAudience"`
	KanameRESTOrigin string `json:"kanameRestOrigin"`
	KanameRESTCAFile string `json:"kanameRestCaFile"`
}

func (c workloadEnrollmentConfig) load(login *CLILoginConfig) (*apiruntime.WorkloadEnrollment, error) {
	if login == nil || login.Registration == nil {
		return nil, errors.New("workload enrollment requires its installed CLI registration client")
	}
	clientID, err := login.Registration.Kaname.oauthClientID()
	if err != nil {
		return nil, err
	}
	roots, err := LoadRoots(c.KanameRESTCAFile)
	if err != nil {
		return nil, err
	}
	return &apiruntime.WorkloadEnrollment{ClusterID: c.ClusterID, VaultAudience: c.VaultAudience,
		RegistrationClientID: clientID, KanameRESTOrigin: c.KanameRESTOrigin, KanameRESTRoots: roots}, nil
}

type RegistrationKey struct {
	Issuer      string                   `json:"issuer"`
	KeyID       string                   `json:"keyId"`
	PublicKey   string                   `json:"publicKey"`
	Scopes      []RegistrationScope      `json:"scopes,omitempty"`
	LiveProject *LiveRegistrationProject `json:"liveProject,omitempty"`
}

type LiveRegistrationProject struct {
	ProvisionerProfile string          `json:"provisionerProfile"`
	Kinds              []regproof.Kind `json:"kinds"`
}

type AssignmentProof struct {
	Audience string                 `json:"audience"`
	Keys     []ProofKey[FenceScope] `json:"keys"`
}

type TrustedBuildTransition struct {
	Proofs         AssignmentProof `json:"proofs"`
	ReportDatabase Database        `json:"reportDatabase"`
}

type ProofKey[Scope any] struct {
	Issuer    string  `json:"issuer"`
	KeyID     string  `json:"keyId"`
	PublicKey string  `json:"publicKey"`
	Scopes    []Scope `json:"scopes"`
}

type RegistrationScope struct {
	Kind               regproof.Kind `json:"kind"`
	AccountID          string        `json:"accountId"`
	ProjectID          string        `json:"projectId"`
	ProvisionerProfile string        `json:"provisionerProfile"`
}

type FenceScope struct {
	Kind      string `json:"kind"`
	TargetID  string `json:"targetId"`
	Mechanism string `json:"mechanism"`
}

type Provisioner struct {
	SubjectID string `json:"subjectId"`
	ClientID  string `json:"clientId"`
	Name      string `json:"name"`
}

// LoadRuntime loads the server's file-backed inputs. The authority clients and
// the WAL controller publishes the database role and schema observed on the primary.
func (c Config) LoadRuntime() (apiruntime.Config, error) {
	return c.loadRuntime(nil)
}

func (c Config) loadRuntime(tasks *controlpull.Queue) (apiruntime.Config, error) {
	var result apiruntime.Config
	var err error
	if result.Listeners, err = c.LoadServer(); err != nil {
		return apiruntime.Config{}, err
	}
	if result.Database, err = c.LoadDatabase(); err != nil {
		return apiruntime.Config{}, err
	}
	if db := result.Database.ConnConfig; db.Database != "iori" || db.User != store.ContractAPIRuntime.Login() {
		return apiruntime.Config{}, errors.New("API database profile must select database iori and login iori_api")
	}
	runtime := c.Runtime
	if runtime.EnvironmentWithdrawal != nil {
		result.EnvironmentWithdrawal, err = runtime.EnvironmentWithdrawal.load(c.InstallationID, c.CLILogin)
		if err != nil {
			return apiruntime.Config{}, fmt.Errorf("load runtime.environmentWithdrawal: %w", err)
		}
	}
	result.DatabaseRequests = runtime.DatabaseRequests
	if runtime.DatabaseOrderStatus != nil {
		if result.DatabaseOrderStatus, err = runtime.DatabaseOrderStatus.load(c.InstallationID, c.Platform.References.Databases); err != nil {
			return apiruntime.Config{}, fmt.Errorf("load runtime.databaseOrderStatus: %w", err)
		}
	}
	if runtime.Victoria != nil {
		if runtime.ApplicationMetrics != nil || runtime.WorkloadUsage != nil || runtime.IngressLogs != nil || runtime.WorkloadLogs != nil {
			return apiruntime.Config{}, errors.New("runtime.victoria requires exclusive native readers")
		}
		if err := runtime.Victoria.load(&result, tasks, c.InstallationID, runtime.PublicKaname.Audience); err != nil {
			return apiruntime.Config{}, fmt.Errorf("load runtime.victoria: %w", err)
		}
	}
	if runtime.ApplicationMetrics != nil {
		if result.ApplicationMetrics, err = runtime.ApplicationMetrics.load(); err != nil {
			return apiruntime.Config{}, fmt.Errorf("load runtime.applicationMetrics: %w", err)
		}
		if cfg := runtime.ApplicationMetrics; cfg.Database {
			if result.DatabaseOrderStatus == nil {
				return apiruntime.Config{}, errors.New("database metrics require runtime.databaseOrderStatus")
			}
			origin, ok := strings.CutSuffix(cfg.QueryRangeURL, "/api/v1/query_range")
			if !ok {
				return apiruntime.Config{}, errors.New("database metrics require the installed observation query endpoint")
			}
			if result.DatabaseMetrics, err = cnpgmetrics.NewReloading(origin+cnpgmetrics.QueryPath, cfg.TLS.Load); err != nil {
				return apiruntime.Config{}, fmt.Errorf("load runtime.applicationMetrics.database: %w", err)
			}
		}
	}
	if runtime.WorkloadUsage != nil {
		cfg := runtime.WorkloadUsage
		result.WorkloadUsageCluster = cfg.ClusterID
		if result.WorkloadUsage, err = workloadusage.NewWithSource(cfg.QueryURL, cfg.TLS.Load, cfg.Source); err != nil {
			return apiruntime.Config{}, fmt.Errorf("load runtime.workloadUsage: %w", err)
		}
	}
	if runtime.IngressLogs != nil {
		if result.IngressLogs, err = runtime.IngressLogs.load(); err != nil {
			return apiruntime.Config{}, fmt.Errorf("load runtime.ingressLogs: %w", err)
		}
	}
	if runtime.WorkloadLogs != nil {
		if result.WorkloadLogs, err = runtime.WorkloadLogs.loadWorkload(); err != nil {
			return apiruntime.Config{}, fmt.Errorf("load runtime.workloadLogs: %w", err)
		}
	}
	if runtime.KanameIssuer == "" || runtime.PublicKaname.Audience == "" || runtime.PrivateKaname.Audience == "" ||
		runtime.PublicKaname.Audience == runtime.PrivateKaname.Audience || runtime.PrivateKaname.PortalClientID != "" {
		return apiruntime.Config{}, errors.New("runtime requires one Kaname issuer and distinct public and controller admissions")
	}
	result.EmptyControllerCatalog = runtime.EmptyControllerCatalog
	result.ControllerDiscoveryPeers = runtime.ControllerDiscoveryPeers
	switch {
	case runtime.EmptyControllerCatalog:
		private := runtime.PrivateKaname
		if runtime.ControllerProfilesFile != "" || runtime.ControllerEnrollmentFiles != nil || len(runtime.ControllerDiscoveryPeers) != 0 ||
			private.ServiceAccountClients != nil || private.TLS != (MTLS{}) || private.SessionRevocation != nil ||
			private.IntrospectionURL != "" || private.IAMAddress != "" || private.Timeout != 0 ||
			runtime.ScopedObservation != nil {
			return apiruntime.Config{}, errors.New("runtime.emptyControllerCatalog requires only the private audience with no controller profiles or scoped observation")
		}
		if !reflect.ValueOf(runtime.AssignmentProof).IsZero() || runtime.TrustedBuildTransition != nil ||
			!reflect.ValueOf(c.Platform.Evidence).IsZero() || c.Platform.Placement != (PlacementConfig{}) {
			return apiruntime.Config{}, errors.New("runtime.emptyControllerCatalog requires omitted controller proof, placement and evidence configuration")
		}
		result.PrivateKaname = access.KanameConfig{Issuer: runtime.KanameIssuer, Audience: private.Audience}
	case runtime.ControllerEnrollmentFiles != nil:
		if runtime.ControllerProfilesFile != "" || len(runtime.PrivateKaname.ServiceAccountClients) != 0 {
			return apiruntime.Config{}, errors.New("configure one controller admission profile source")
		}
		result.Controllers, runtime.PrivateKaname.ServiceAccountClients, err = loadEnrolledControllerProfiles(
			c.InstallationID, runtime.KanameIssuer, runtime.PrivateKaname.Audience, runtime.ControllerEnrollmentFiles)
		if err != nil {
			return apiruntime.Config{}, err
		}
	case len(runtime.PrivateKaname.ServiceAccountClients) == 0:
		return apiruntime.Config{}, errors.New("runtime requires installed controller service account clients")
	}
	if err := runtime.loadPublicPortalClientID(); err != nil {
		return apiruntime.Config{}, err
	}
	if result.PublicKaname, err = c.loadKanameAdmission(runtime.PublicKaname); err != nil {
		return apiruntime.Config{}, fmt.Errorf("load runtime.publicKaname: %w", err)
	}
	if c.CLILogin != nil && c.CLILogin.GatewayBrowser != nil {
		result.Listeners.Browser, err = c.loadBrowserProfile(result.PublicKaname)
		if err != nil {
			return apiruntime.Config{}, err
		}
	}
	if c.Maintenance != nil {
		if result.Maintenance, err = c.Maintenance.load(result.PublicKaname.PortalClientID); err != nil {
			return apiruntime.Config{}, fmt.Errorf("configure maintenance API: %w", err)
		}
	}
	if !runtime.EmptyControllerCatalog {
		if result.PrivateKaname, err = c.loadKanameAdmission(runtime.PrivateKaname); err != nil {
			return apiruntime.Config{}, fmt.Errorf("load runtime.privateKaname: %w", err)
		}
		if result.Controllers == nil {
			if result.Controllers, err = LoadControllerProfiles(c.InstallationID, runtime.ControllerProfilesFile); err != nil {
				return apiruntime.Config{}, err
			}
		}
	}
	if err := runtime.checkProofKeySeparation(); err != nil {
		return apiruntime.Config{}, err
	}
	if result.Registration, err = runtime.Registration.load(runtime.KanameAuthorities != nil); err != nil {
		return apiruntime.Config{}, fmt.Errorf("configure registration confirmation: %w", err)
	}
	if pipeline := runtime.ImagePipeline; pipeline != nil {
		if !applicationpublish.ValidRegistry(pipeline.Registry) || c.CLILogin == nil || !result.Registration.NativeOnly {
			return apiruntime.Config{}, errors.New("the external image pipeline requires a fixed source, interactive login and native registration")
		}
		roots, err := LoadRoots(pipeline.PublisherClientCA)
		if err != nil {
			return apiruntime.Config{}, fmt.Errorf("configure image publisher client trust: %w", err)
		}
		var issuerCA []byte
		if c.VaultProjectionAuthority != nil && c.VaultProjectionAuthority.NativeWorkloads != nil {
			issuerCA, err = readMaterial(c.Private.ClientCAFile, maxCertificateSize, false)
			if err != nil {
				return apiruntime.Config{}, errors.New("configure managed HTTPS client trust")
			}
		}
		result.ImagePipeline = &apiruntime.ImagePipeline{
			IssuerClientCAPEM: issuerCA,
			Registry:          pipeline.Registry, Installation: c.InstallationID, PublisherRoots: roots,
			ServerCertificate: func() (tls.Certificate, error) {
				return loadKeyPair(c.Public.CertificateFile, c.Public.KeyFile)
			},
		}
	}
	if runtime.WorkloadEnrollment != nil {
		if result.WorkloadEnrollment, err = runtime.WorkloadEnrollment.load(c.CLILogin); err != nil {
			return apiruntime.Config{}, fmt.Errorf("configure workload enrollment: %w", err)
		}
		if c.protectedMetricsKaname() {
			file := runtime.WorkloadEnrollment.KanameRESTCAFile
			result.WorkloadEnrollment.KanameRESTReadTLS = func() (ioriclient.WorkloadEnrollmentTLS, error) { return loadKanameRESTTLS(file) }
		}
	}
	if !runtime.EmptyControllerCatalog {
		if result.AssignmentProof, err = runtime.AssignmentProof.load(); err != nil {
			return apiruntime.Config{}, fmt.Errorf("configure assignment proofs: %w", err)
		}
	}
	if transition := runtime.TrustedBuildTransition; transition != nil {
		result.TrustedBuildTransition, err = transition.load(c.InstallationID)
		if err != nil {
			return apiruntime.Config{}, fmt.Errorf("configure trusted-build transition proofs: %w", err)
		}
	}
	if result.Preconditions, err = loadRing(c.PreconditionKeys, service.NewPreconditionKeys); err != nil {
		return apiruntime.Config{}, fmt.Errorf("configure preconditionKeys: %w", err)
	}
	if result.Cursors, err = loadRing(c.CursorKeys, service.NewCursorKeys); err != nil {
		return apiruntime.Config{}, fmt.Errorf("configure cursorKeys: %w", err)
	}
	if result.VaultKeys, err = loadRing(c.VaultDigestKeys, vaultinput.NewKeyRing); err != nil {
		return apiruntime.Config{}, fmt.Errorf("configure vaultDigestKeys: %w", err)
	}
	if migration := runtime.DatabaseMigration; migration != nil {
		if result.DatabaseMigration, err = migration.load(c); err != nil {
			return apiruntime.Config{}, fmt.Errorf("load runtime.databaseMigration: %w", err)
		}
	}
	return result, nil
}

func (c *RuntimeConfig) loadPublicPortalClientID() error {
	if c.PublicPortalClientIDFile == "" {
		return nil
	}
	if c.PublicKaname.PortalClientID != "" {
		return errors.New("configure one public Kaname portal client ID source")
	}
	raw, err := readMaterial(c.PublicPortalClientIDFile, 128, false)
	if err != nil || !kanameauthority.ValidInteractiveOAuthClientID(string(raw)) {
		return errors.New("cannot load the enrolled public Kaname portal client ID")
	}
	c.PublicKaname.PortalClientID = string(raw)
	return nil
}

func (c RuntimeConfig) checkProofKeySeparation() error {
	registrationKeys := make(map[string]struct{}, len(c.Registration.Keys))
	// The proof loaders accept only the canonical encoding of each public key.
	for _, key := range c.Registration.Keys {
		registrationKeys[key.PublicKey] = struct{}{}
	}
	assignmentKeys := make(map[string]struct{}, len(c.AssignmentProof.Keys))
	for _, key := range c.AssignmentProof.Keys {
		if _, reused := registrationKeys[key.PublicKey]; reused {
			return errors.New("registration and assignment proofs require separate Ed25519 keys")
		}
		assignmentKeys[key.PublicKey] = struct{}{}
	}
	if transition := c.TrustedBuildTransition; transition != nil {
		if transition.Proofs.Audience != c.AssignmentProof.Audience {
			return errors.New("trusted-build transition and assignment proofs require the same barrier audience")
		}
		for _, key := range transition.Proofs.Keys {
			_, registration := registrationKeys[key.PublicKey]
			_, assignment := assignmentKeys[key.PublicKey]
			if registration || assignment {
				return errors.New("trusted-build transition proofs require separate Ed25519 keys")
			}
		}
	}
	return nil
}

func loadRing[T any](c KeyRing, newRing func(string, map[string][]byte) (T, error)) (T, error) {
	keys, err := c.Load()
	if err != nil {
		var zero T
		return zero, err
	}
	defer func() {
		for _, material := range keys {
			clear(material)
		}
	}()
	return newRing(c.Active, keys)
}

func (c RegistrationConfig) load(nativeKaname bool) (apiruntime.RegistrationPolicy, error) {
	policy := apiruntime.RegistrationPolicy{
		NativeOnly: c.NativeOnly, CatalogRevision: c.CatalogRevision,
		ModelRevision: c.ModelRevision, ModelDigest: c.ModelDigest,
	}
	if c.NativeOnly {
		if !nativeKaname {
			return apiruntime.RegistrationPolicy{}, errors.New("native-only registration requires the native Kaname authority")
		}
		if c.Audience != "" || len(c.Keys) != 0 || len(c.Provisioners) != 0 {
			return apiruntime.RegistrationPolicy{}, errors.New("native-only registration cannot configure a signed proof audience, keys or provisioners")
		}
		return policy, nil
	}
	keys := make([]regproof.TrustedKey, 0, len(c.Keys))
	for _, key := range c.Keys {
		public, err := decodeProofKey(key.PublicKey)
		if err != nil {
			return apiruntime.RegistrationPolicy{}, err
		}
		scopes := make([]regproof.Scope, 0, len(key.Scopes))
		for _, scope := range key.Scopes {
			scopes = append(scopes, regproof.Scope(scope))
		}
		trusted := regproof.TrustedKey{Issuer: key.Issuer, KeyID: key.KeyID, PublicKey: public, Scopes: scopes}
		if key.LiveProject != nil {
			if !nativeKaname {
				return apiruntime.RegistrationPolicy{}, errors.New("live Project registration requires the native Kaname authority")
			}
			live := regproof.LiveProjectTrust(*key.LiveProject)
			trusted.LiveProject = &live
		}
		keys = append(keys, trusted)
	}
	proofs, err := regproof.NewVerifier(c.Audience, keys)
	if err != nil {
		return apiruntime.RegistrationPolicy{}, err
	}
	provisioners := make([]service.ProvisionerProfile, 0, len(c.Provisioners))
	for _, provisioner := range c.Provisioners {
		provisioners = append(provisioners, service.ProvisionerProfile(provisioner))
	}
	policy.Provisioners, policy.Proofs = provisioners, proofs
	return policy, nil
}

func (c AssignmentProof) load() (*fenceproof.Verifier, error) {
	keys, err := c.loadKeys()
	if err != nil {
		return nil, err
	}
	return fenceproof.NewVerifier(c.Audience, keys)
}

func (c TrustedBuildTransition) load(installationID string) (*apiruntime.TrustedBuildTransitionConfig, error) {
	database, err := c.ReportDatabase.Load()
	if err != nil {
		return nil, fmt.Errorf("load verifier report database: %w", err)
	}
	if db := database.ConnConfig; db.Database != "iori" || db.User != store.ContractAPIReport.Login() {
		return nil, errors.New("trusted-build report profile must select database iori and login iori_api_report")
	}
	keys, err := c.Proofs.loadKeys()
	if err != nil {
		return nil, err
	}
	proofs, err := fenceproof.NewTransitionVerifier(installationID, c.Proofs.Audience, keys)
	if err != nil {
		return nil, err
	}
	return &apiruntime.TrustedBuildTransitionConfig{InstallationID: installationID, ReportDatabase: database, Proofs: proofs}, nil
}

func (c AssignmentProof) loadKeys() ([]fenceproof.TrustedKey, error) {
	keys := make([]fenceproof.TrustedKey, 0, len(c.Keys))
	for _, key := range c.Keys {
		public, err := decodeProofKey(key.PublicKey)
		if err != nil {
			return nil, err
		}
		scopes := make([]fenceproof.Scope, 0, len(key.Scopes))
		for _, scope := range key.Scopes {
			scopes = append(scopes, fenceproof.Scope(scope))
		}
		keys = append(keys, fenceproof.TrustedKey{Issuer: key.Issuer, KeyID: key.KeyID, PublicKey: public, Scopes: scopes})
	}
	return keys, nil
}

func decodeProofKey(encoded string) (ed25519.PublicKey, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != encoded {
		return nil, errors.New("proof keys require a canonical base64url Ed25519 public key")
	}
	return ed25519.PublicKey(key), nil
}
