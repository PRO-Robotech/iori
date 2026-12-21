// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	infrastructureSocket = "/run/iori/control/api/controller.sock"
	infrastructureInput  = "/var/run/iori/control-input/"
	controlProfile       = "cnpg-profile"
	controlPins          = "qualification-clients"
	controlGuard         = "guard-peer"
	controlFence         = "writer-fence"
	controlTenant        = "log-tenant"
	controlWorkload      = "workload-observation"
	controlDeployment    = "fixed-deployment"
	controlDelivery      = "delivery-observation"
	controlDatabaseLogin = "database-data-login"
	controlVaultProof    = "vault-projection-proof"
)

// The controller derives endpoints, Kubernetes objects and credentials from
// its own mounts. Incoming tasks cannot select another object or address.
type infrastructureRequest struct {
	Deployment                    *fixedDeploymentTask     `json:",omitempty"`
	Delivery                      *deliveryObservationTask `json:",omitempty"`
	VaultProof                    *vaultProofRequest       `json:",omitempty"`
	DatabaseLogin                 *databaseLoginIntent     `json:",omitempty"`
	Workload                      *workloadFactRequest     `json:",omitempty"`
	Profile                       *cnpgProfileRequest      `json:",omitempty"`
	Operation                     string
	ServingPin, PeerPin           [sha256.Size]byte
	Query                         *dbordereffect.CNPGWriterGuardFenceQuery
	RegistryUID                   string
	Account, Project, Application string
}

type infrastructureResult struct {
	Deployment                        *fixedDeploymentPublication `json:",omitempty"`
	Delivery                          *deliveryObservationResult  `json:",omitempty"`
	VaultProof                        *vaultProofResult           `json:",omitempty"`
	Workload                          *workloadFactPublication    `json:",omitempty"`
	Profile                           *cnpgProfilePublication     `json:",omitempty"`
	Operation                         string
	Serving, Reader, Verifier, Target [sha256.Size]byte
	Epoch                             *cnpgKindWriterFenceEpoch
	Fence                             *cnpgKindWriterFenceResponse
	Tenant                            observationregistry.Tenant
	Found                             bool
}

type infrastructureReconciler struct {
	deployments fixedDeploymentReaders
	podReaders  scopedPodReaders
	readers     deliveryReaderGrants
	proof       *vaultProofController
	database    *databaseLoginController
	workloads   *workloadFactReconciler
	fence       *cnpgFenceController
	registryUID string
	tenant      observabilityhttp.TenantResolver
}

func (c Config) usesControllerProof() bool {
	return c.VaultProjectionAuthority != nil && c.VaultProjectionAuthority.ControllerProof
}

func (c Config) needsInfrastructureController() bool {
	return len(c.Platform.Evidence.KubernetesReadback) > 0 || c.needsKindInfrastructure()
}

func (c Config) needsKindInfrastructure() bool {
	return c.CNPGKindWriterFence != nil || c.Runtime.Victoria != nil || c.WorkloadObservations != nil || c.usesControllerProof()
}

// RunInfrastructureController opens no public listener or SQL connection.
// Only this container receives the Kubernetes token and D5 probe identity.
func RunInfrastructureController(ctx context.Context, path string) error {
	if path == routeObservationInput || path == nativeRouteObservationInput {
		return runRouteObservationController(ctx, path)
	}
	if path != infrastructureInput+"config.json" {
		return dborderowner.ErrInvalid
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return errors.New("read infrastructure controller configuration")
	}
	defer clear(raw)
	var cfg Config
	// Do not resolve the server's key or credential references in this process.
	if decodeConfig(raw, &cfg) != nil || cfg.Version != 1 || !jwsv1.ValidID(cfg.InstallationID) ||
		(cfg.needsKindInfrastructure() && cfg.InstallationID != "iori-mvp") ||
		!cfg.needsInfrastructureController() {
		return dborderowner.ErrInvalid
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var controller infrastructureReconciler
	mount := observationMount
	if p := cfg.CNPGKindWriterFence; p != nil {
		mount = cnpgKindFenceMount
		chain, err := readMaterial(infrastructureInput+"server.crt", maxCertificateSize, false)
		if err != nil {
			return dborderowner.ErrUnavailable
		}
		block, _ := pem.Decode(chain)
		if block == nil || block.Type != "CERTIFICATE" {
			return dborderowner.ErrInvalid
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return dborderowner.ErrInvalid
		}
		controller.fence, err = p.newFenceController(ctx, leaf)
		if err != nil {
			return err
		}
		defer controller.fence.stop()
	}
	if len(cfg.Platform.Evidence.KubernetesReadback) > 0 {
		deployments, closeReaders, err := cfg.openFixedDeployments("https://kubernetes.default.svc", mount+"kube-ca.crt", mount+"token")
		if err != nil {
			return err
		}
		defer closeReaders()
		controller.deployments = deployments
	}
	if cfg.usesControllerProof() {
		controller.proof = newVaultProofController(cfg.InstallationID)
	}
	if cfg.WorkloadObservations != nil {
		scope, err := cfg.workloadObservationScope()
		if err != nil {
			return err
		}
		observations, closeReader, err := openWorkloadFactReconciler(scope, "https://kubernetes.default.svc", mount+"kube-ca.crt", mount+"token")
		if err != nil {
			return err
		}
		defer closeReader()
		if component := cfg.WorkloadObservations.DatabaseComponent; component != "" {
			controller.database, err = newDatabaseLoginController(scope, component, mount)
			if err != nil {
				return err
			}
		}
		controller.readers, err = cfg.deliveryReaderGrants(scope)
		if err != nil {
			return err
		}
		controller.podReaders, err = openControllerPodReaders(cfg.WorkloadObservations.PodAudit, controller.readers, "https://kubernetes.default.svc", mount+"kube-ca.crt", mount+"token", controllerPodAuditPath)
		if err != nil {
			return err
		}
		controller.workloads = observations
	}
	if v := cfg.Runtime.Victoria; v != nil {
		roots, err := LoadRoots(mount + "kube-ca.crt")
		if err != nil {
			return err
		}
		uid := kubeobserve.UID(v.RegistryUID)
		reader, err := kubeobserve.NewObservationRegistryClient(kubeobserve.RouteReferenceReaderConfig{
			Origin: "https://kubernetes.default.svc", RootCAs: roots,
			Credentials: effectTokenFile(mount+"token", true), Timeout: time.Second,
		}, uid)
		if err != nil {
			return err
		}
		defer reader.Close()
		controller.registryUID = v.RegistryUID
		controller.tenant = resolveVictoriaTenant(uid, reader.Read)
	}
	return controlpull.Run(ctx, infrastructureSocket, 16, controller.reconcile)
}

type reconciliationConfirmKey struct{}

// Only the serving API has a SQL identity for the protected confirmation.
// The intermediate response is accepted once on the same pending exchange.
func confirmDuringReconciliation(ctx context.Context, installation string, fingerprint [sha256.Size]byte) (string, time.Time, time.Time, error) {
	confirm, ok := ctx.Value(reconciliationConfirmKey{}).(controlpull.Confirm)
	if !ok || confirm == nil || ctx.Err() != nil || installation != "iori-mvp" || fingerprint == ([sha256.Size]byte{}) {
		return "", time.Time{}, time.Time{}, dborderowner.ErrDenied
	}
	return confirm(ctx, installation, fingerprint)
}

func (c *infrastructureReconciler) reconcile(ctx context.Context, raw []byte, confirm controlpull.Confirm) ([]byte, error) {
	var q infrastructureRequest
	if ctx.Err() != nil || !decodeDatabaseOwnerPacket(raw, &q) || (q.Profile != nil) != (q.Operation == controlProfile) ||
		(q.DatabaseLogin != nil) != (q.Operation == controlDatabaseLogin) ||
		(q.VaultProof != nil) != (q.Operation == controlVaultProof) ||
		(q.Delivery != nil) != (q.Operation == controlDelivery) ||
		(q.Deployment != nil) != (q.Operation == controlDeployment) ||
		(q.Workload != nil) != (q.Operation == controlWorkload) || (confirm != nil) != (q.Operation == controlFence || q.Operation == controlDatabaseLogin) {
		return nil, dborderowner.ErrDenied
	}
	result := infrastructureResult{Operation: q.Operation}
	var empty [sha256.Size]byte
	if q.Operation == controlDeployment {
		if q.ServingPin != empty || q.PeerPin != empty || q.Query != nil || q.RegistryUID != "" ||
			q.Account != "" || q.Project != "" || q.Application != "" {
			return nil, dborderowner.ErrDenied
		}
		publication, err := c.deployments.observe(ctx, *q.Deployment)
		if err != nil {
			return nil, err
		}
		result.Deployment = &publication
		return json.Marshal(result)
	}
	if q.Operation == controlVaultProof {
		if c.proof == nil || q.ServingPin != empty || q.PeerPin != empty || q.Query != nil ||
			q.RegistryUID != "" || q.Account != "" || q.Project != "" || q.Application != "" {
			return nil, dborderowner.ErrDenied
		}
		publication, err := c.proof.observe(ctx, *q.VaultProof)
		if err != nil {
			return nil, err
		}
		result.VaultProof = &publication
		return json.Marshal(result)
	}
	if q.Operation == controlDatabaseLogin {
		if c.database == nil || q.ServingPin != empty || q.PeerPin != empty || q.Query != nil ||
			q.RegistryUID != "" || q.Account != "" || q.Project != "" || q.Application != "" {
			return nil, dborderowner.ErrDenied
		}
		return c.database.issue(ctx, *q.DatabaseLogin, confirm)
	}
	if q.Operation == controlWorkload || q.Operation == controlDelivery {
		if c.workloads == nil || q.ServingPin != empty || q.PeerPin != empty || q.Query != nil ||
			q.RegistryUID != "" || q.Account != "" || q.Project != "" || q.Application != "" {
			return nil, dborderowner.ErrDenied
		}
		if q.Delivery != nil {
			publication, err := c.observeDelivery(ctx, *q.Delivery)
			if err != nil {
				return nil, err
			}
			result.Delivery = &publication
			return json.Marshal(result)
		}
		publication, err := c.workloads.observe(ctx, *q.Workload)
		if err != nil {
			return nil, err
		}
		result.Workload = &publication
		return json.Marshal(result)
	}
	if q.Operation == controlTenant {
		if c.tenant == nil || q.RegistryUID == "" || q.RegistryUID != c.registryUID || q.ServingPin != empty || q.PeerPin != empty || q.Query != nil ||
			!jwsv1.ValidID(q.Account) || !jwsv1.ValidID(q.Project) || !jwsv1.ValidID(q.Application) {
			return nil, dborderowner.ErrDenied
		}
		tenant, found, err := c.tenant(ctx, store.Address{AccountID: q.Account, ProjectID: q.Project, ApplicationID: q.Application})
		if err != nil || ctx.Err() != nil {
			return nil, dborderowner.ErrUnavailable
		}
		result.Tenant, result.Found = tenant, found
		return json.Marshal(result)
	}
	a := c.fence
	if a == nil || a.lifetime.Err() != nil || q.ServingPin == empty || q.ServingPin != a.servingPin ||
		q.RegistryUID != "" || q.Account != "" || q.Project != "" || q.Application != "" ||
		(q.Operation != controlFence && (q.Query != nil || q.PeerPin != empty)) {
		return nil, dborderowner.ErrDenied
	}
	result.Serving = a.servingPin
	switch q.Operation {
	case controlProfile:
		profile, err := a.observeProfile(ctx, *q.Profile)
		if err != nil {
			return nil, err
		}
		result.Profile = profile
	case controlPins:
		pins, err := a.qualificationClientPins(ctx)
		if err != nil {
			return nil, err
		}
		result.Reader, result.Verifier = pins.reader, pins.verifier
	case controlGuard:
		peer, err := a.guardStatePeer(ctx)
		if err != nil {
			return nil, err
		}
		result.Reader, result.Verifier = peer.clients.reader, peer.clients.verifier
		result.Target, result.Epoch = peer.targetPin, &peer.epoch

	case controlFence:
		if q.Query == nil || !jwsv1.ValidJTI(q.Query.Challenge) || q.PeerPin == empty {
			return nil, dborderowner.ErrDenied
		}
		fence, pin, err := a.open(ctx)
		if err != nil || pin != q.PeerPin {
			return nil, dborderowner.ErrDenied
		}
		observation, signature, err := fence.ReadFence(context.WithValue(ctx, reconciliationConfirmKey{}, confirm), *q.Query)
		if err != nil {
			return nil, err
		}
		_, currentPin, err := a.open(ctx)
		if err != nil || currentPin != pin {
			return nil, dborderowner.ErrDenied
		}
		result.Target = pin
		result.Fence = &cnpgKindWriterFenceResponse{Version: 1, Observation: observation, Signature: signature}
	default:
		return nil, dborderowner.ErrInvalid
	}
	if ctx.Err() != nil || a.lifetime.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return json.Marshal(result)
}
