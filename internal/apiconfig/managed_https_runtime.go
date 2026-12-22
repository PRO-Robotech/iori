// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativeadmission"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// assignmentManagedHTTPS enrolls installed platform identities. Tenant route
// resources and their names come from the authorized web assignment.
type assignmentManagedHTTPS struct {
	ObservationRegistry  *assignmentObservationRegistry   `json:"observationRegistry,omitempty"`
	GatewayClass         kubeobserve.RouteReferenceObject `json:"gatewayClass"`
	CertificateRequester kubeobserve.RouteReferenceObject `json:"certificateRequester"`
	ControllerName       string                           `json:"controllerName"`
	EnvoyNamespace       string                           `json:"envoyNamespace"`
	ClusterDomain        string                           `json:"clusterDomain"`
	ExternalDomain       string                           `json:"externalDomain,omitempty"`
	VaultOrigin          string                           `json:"vaultOrigin"`
	VaultPKIMount        string                           `json:"vaultPkiMount"`
	VaultAuthMount       string                           `json:"vaultAuthMount"`
	RouteCAFile          string                           `json:"routeCaFile"`
	AuditFile            string                           `json:"auditFile,omitempty"`
	CreateWitness        bool                             `json:"createWitness,omitempty"`
}

type assignmentObservationRegistry struct {
	ConfigMapUID string `json:"configMapUid"`
	ReleaseName  string `json:"releaseName,omitempty"`
}

type assignmentManagedHTTPSRuntime struct {
	requests        nativeadmission.ManagedHTTPSRequestAdmission
	guard           *nativeadmission.ManagedHTTPSAdmission
	writer          *kubeobserve.ManagedHTTPSWriter
	observer        *kubeobserve.ManagedHTTPSObserver
	authority       *managedHTTPSAuthority
	registry        *kubeobserve.ObservationRegistryClient
	metricsRegistry *kubeobserve.ObservationRegistryClient
	metricsMirror   *observationregistry.MetricsMirror
}

func (w *loadedAssignmentInstallationWorkload) openManagedHTTPS(ctx context.Context, cfg assignmentControllerConfig,
	config *assignmentManagedHTTPS, identity *kubeobserve.ProfileIdentityReader,
) (*assignmentManagedHTTPSRuntime, error) {
	lookup := w.deploymentApproval()
	if config == nil || lookup == nil || lookup.plans == nil || lookup.plans.preparation == nil ||
		lookup.targets == nil || lookup.kubernetes == nil || lookup.journal == nil || identity == nil || w.effectCredential == nil {
		return nil, errors.New("managed HTTPS requires the installed ordinary workload gate and projected writer")
	}
	profile, err := config.profile(cfg.InstallationID, w.config.ClusterID)
	if err != nil {
		return nil, err
	}
	roots, err := LoadRoots(config.RouteCAFile)
	if err != nil {
		return nil, errors.New("managed HTTPS requires the trusted route CA bundle")
	}
	var readAudit func(context.Context, string, string, string) ([]byte, error)
	if !config.CreateWitness {
		readAudit, err = openManagedHTTPSAudit(config.AuditFile)
		if err != nil {
			return nil, err
		}
	}
	actor, err := w.managedHTTPSWriter(ctx, identity)
	if err != nil {
		return nil, err
	}
	cert := profile.CertificateRequester
	if err := identity.CheckServiceAccount(ctx, cert.Namespace, cert.Name, kubeobserve.UID(cert.UID)); err != nil {
		return nil, errors.New("managed HTTPS requires the current installed cert-manager identity")
	}
	var receipts *kubeobserve.ManagedHTTPSReceipts
	var openJournal func(string) (*os.File, error)
	if cfg.StateVolume != "" {
		if cfg.journal == nil {
			return nil, errors.New("managed HTTPS requires the locked controller journal")
		}
		openJournal = cfg.journal.OpenPrivateDirectory
		receipts, err = kubeobserve.OpenManagedHTTPSReceiptsAt(cfg.StateDirectory, openJournal)
	} else {
		receipts, err = kubeobserve.OpenManagedHTTPSReceipts(cfg.StateDirectory)
	}
	if err != nil {
		return nil, err
	}
	authority := &managedHTTPSAuthority{profile: profile, lookup: lookup}
	reader := kubeobserve.RouteReferenceReaderConfig{Origin: w.identity.Origin, RootCAs: w.identity.RootCAs,
		Credentials: w.identity.Credentials, Timeout: w.identity.Timeout}
	observer, err := kubeobserve.NewManagedHTTPSObserver(reader, roots)
	if err != nil {
		return nil, err
	}
	guard, err := nativeadmission.NewManagedHTTPSAdmission(nativeadmission.ManagedHTTPSAdmissionConfig{
		ClusterID: profile.ClusterID, InstallationID: profile.InstallationID, StateDirectory: cfg.StateDirectory, OpenJournal: openJournal,
		Writer: actor, WriterCredential: w.effectCredential, ReadAudit: readAudit,
		ResolveAuthorizedRoute: authority.admittedRoute, ResolveAuthorizedUpdate: authority.admittedUpdate,
		CheckWorkload: observer.VerifyCreateWorkload,
	})
	if err != nil {
		_ = observer.Close()
		return nil, err
	}
	reader.Credentials = guard.WriterCredentials
	writer, err := kubeobserve.NewManagedHTTPSWriter(kubeobserve.ManagedHTTPSWriterConfig{
		Kubernetes: reader, ClusterID: profile.ClusterID, Receipts: receipts,
		BeginCreate: guard.BeginCreate, BeginUpdate: guard.BeginUpdate,
		Audit: guard.Audit(), ReadCreateCandidate: guard.ReadCreateCandidate,
		CloseUnadmittedCreate: guard.CloseUnadmittedCreate,
	})
	if err != nil {
		_ = observer.Close()
		return nil, err
	}
	runtime := &assignmentManagedHTTPSRuntime{guard: guard, writer: writer, observer: observer, authority: authority}
	runtime.requests = nativeadmission.ManagedHTTPSRequestAdmission{
		Requester: profile.CertificateRequester,
		Check: func(ctx context.Context, req kubeobserve.ManagedHTTPSCertificateRequest) error {
			return observer.CheckCertificateRequest(ctx, receipts, req, authority.checkCertificate)
		},
	}
	reader.Credentials = w.effectCredential
	if err := runtime.openObservationRegistry(reader, config.ObservationRegistry); err != nil {
		runtime.close()
		return nil, err
	}
	return runtime, nil
}

func (w *loadedAssignmentInstallationWorkload) managedHTTPSWriter(ctx context.Context, identity *kubeobserve.ProfileIdentityReader) (kubeobserve.PreparedWorkloadCreateActor, error) {
	const missing = "managed HTTPS requires the exact running controller Pod's projected Kubernetes writer credential"
	var empty kubeobserve.PreparedWorkloadCreateActor
	credential, err := w.effectCredential(ctx)
	if err != nil || ctx.Err() != nil || !w.tokenScope.matches(credential, time.Now()) {
		return empty, errors.New(missing)
	}
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(credential)
	scope := w.tokenScope
	if err != nil || actor.Username != scope.writerUsername() || actor.Namespace != scope.namespace ||
		actor.ServiceAccount != scope.serviceAccount || actor.PodName != scope.podName || actor.PodUID != scope.podUID ||
		identity.CheckServiceAccount(ctx, actor.Namespace, actor.ServiceAccount, kubeobserve.UID(actor.UID)) != nil {
		return empty, errors.New(missing)
	}
	// WriterCredentials freezes each operation's token JTI across kubelet rotation.
	actor.CredentialID = ""
	return actor, nil
}

func (c assignmentManagedHTTPS) profile(installation, cluster string) (kubeobserve.ManagedHTTPSProfile, error) {
	if c.ObservationRegistry != nil && !managedHTTPSUID(c.ObservationRegistry.ConfigMapUID) {
		return kubeobserve.ManagedHTTPSProfile{}, errors.New("observation registry requires the exact installed ConfigMap UID")
	}
	if registry := c.ObservationRegistry; registry != nil && registry.ReleaseName != "" && !managedHTTPSDNS(registry.ReleaseName, false) {
		return kubeobserve.ManagedHTTPSProfile{}, errors.New("metrics registry requires the installed Helm release name")
	}
	// Select one source of creation evidence explicitly. A missing or broken
	// audit mount must never downgrade an in-flight audited create.
	if !validMaterialPath(c.RouteCAFile) || c.CreateWitness == (c.AuditFile != "") ||
		(!c.CreateWitness && (!validMaterialPath(c.AuditFile) || c.RouteCAFile == c.AuditFile)) {
		return kubeobserve.ManagedHTTPSProfile{}, errors.New("invalid managed HTTPS installation profile")
	}
	return c.installedProfile(installation, cluster)
}

func (c assignmentManagedHTTPS) installedProfile(installation, cluster string) (kubeobserve.ManagedHTTPSProfile, error) {
	return c.platformProfile(installation, cluster, false)
}

func (c assignmentManagedHTTPS) platformProfile(installation, cluster string, deferredClass bool) (kubeobserve.ManagedHTTPSProfile, error) {
	origin, err := ioriclient.NormalizeOrigin(c.VaultOrigin)
	parsed, parseErr := url.Parse(origin)
	domain, controller, scoped := strings.Cut(c.ControllerName, "/")
	if !jwsv1.ValidID(installation) || !jwsv1.ValidID(cluster) ||
		c.GatewayClass.Namespace != "" || !managedHTTPSDNS(c.GatewayClass.Name, false) ||
		(deferredClass && c.GatewayClass.UID != "") || (!deferredClass && !managedHTTPSUID(c.GatewayClass.UID)) ||
		!spec.ValidComponentID(c.CertificateRequester.Namespace) || !managedHTTPSDNS(c.CertificateRequester.Name, false) || !managedHTTPSUID(c.CertificateRequester.UID) ||
		!spec.ValidComponentID(c.EnvoyNamespace) || !managedHTTPSDNS(c.ClusterDomain, true) ||
		(c.ExternalDomain != "" && !managedHTTPSDNS(c.ExternalDomain, true)) ||
		!scoped || !managedHTTPSDNS(domain, true) || controller == "" || len(c.ControllerName) > 253 ||
		strings.ContainsAny(controller, " \t\r\n\x00") || err != nil || parseErr != nil || origin != c.VaultOrigin ||
		!managedHTTPSDNS(parsed.Hostname(), true) || c.VaultAuthMount != kubeobserve.ManagedHTTPSVaultAuthMount ||
		c.VaultPKIMount != kubeobserve.ManagedHTTPSVaultPKIMount {
		return kubeobserve.ManagedHTTPSProfile{}, errors.New("invalid managed HTTPS installation profile")
	}
	profile := kubeobserve.ManagedHTTPSProfile{
		InstallationID: installation, ClusterID: cluster, GatewayClass: c.GatewayClass, CertificateRequester: c.CertificateRequester,
		ControllerName: c.ControllerName, EnvoyNamespace: c.EnvoyNamespace, ClusterDomain: c.ClusterDomain, ExternalDomain: c.ExternalDomain,
		VaultOrigin: c.VaultOrigin, VaultPKIMount: c.VaultPKIMount, VaultAuthMount: c.VaultAuthMount,
	}
	if !deferredClass && !profile.Valid() {
		return kubeobserve.ManagedHTTPSProfile{}, errors.New("invalid managed HTTPS installation profile")
	}
	return profile, nil
}

func managedHTTPSUID(raw string) bool {
	uid, err := uuid.Parse(raw)
	return err == nil && uid != uuid.Nil && uid.String() == raw
}

func managedHTTPSDNS(value string, domain bool) bool {
	if len(value) > 253 || (domain && !strings.ContainsRune(value, '.')) {
		return false
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return false
	}
	for part := range strings.SplitSeq(value, ".") {
		if !spec.ValidComponentID(part) {
			return false
		}
	}
	return true
}

func (r *assignmentManagedHTTPSRuntime) close() {
	_ = r.metricsRegistry.Close()
	_ = r.registry.Close()
	_ = r.writer.Close()
	_ = r.observer.Close()
}

func (w *loadedAssignmentInstallationWorkload) managedHTTPS() *assignmentManagedHTTPSRuntime {
	if w == nil {
		return nil
	}
	return w.managedHTTPSRuntime
}

// reconcileManagedHTTPS uses the exact Issuer UID confirmed by its owner. The
// writer and observer keep URL publication tied to the same live assignment.
func (w *loadedAssignmentInstallationWorkload) reconcileManagedHTTPS(ctx context.Context, scope ownercontrol.Scope,
	component string, version kubeobserve.ManagedHTTPSRevision, issuerUID string, issuerPlan kubeobserve.ManagedHTTPSIssuerPlan,
	checkReady assignmentcontroller.ManagedHTTPSCurrentCheck, traffic kubeobserve.ManagedHTTPSTrafficBasis,
) (kubeobserve.ManagedHTTPSObservation, error) {
	runtime := w.managedHTTPS()
	if runtime == nil || checkReady == nil {
		return kubeobserve.ManagedHTTPSObservation{}, kubeobserve.ErrManagedHTTPSPending
	}
	bound, err := runtime.authority.resolve(ctx, scope, component, version)
	if err != nil {
		return kubeobserve.ManagedHTTPSObservation{}, err
	}
	if bound.issuer.GetIssuerUid() != issuerUID || bound.plan.IssuerPlan() != issuerPlan || traffic.Revision != version {
		return kubeobserve.ManagedHTTPSObservation{}, workloadfence.ErrStale
	}
	checkCurrent := func(ctx context.Context) error {
		return runtime.authority.checkCurrent(ctx, scope, component, version, checkReady,
			func(_ context.Context, current managedHTTPSSelection) error {
				if current.selection != bound.selection || !proto.Equal(current.policy, bound.policy) || !proto.Equal(current.issuer, bound.issuer) {
					return workloadfence.ErrStale
				}
				return nil
			})
	}
	return runtime.observer.ReconcileWithTraffic(ctx, bound.plan, checkCurrent, runtime.writer.Provision(version, issuerUID), traffic)
}
