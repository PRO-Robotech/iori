// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	jobObservationPath  = "/internal/iori/v1/job-installation"
	observeJobAdmission = "admission"
	observeJobProfile   = "identity"
	observeJobMaterial  = "material"
	observeJobVersion   = "version"
)

type jobObservationRequest struct {
	ID           string                  `json:"id"`
	Kind         string                  `json:"kind"`
	CreatorUID   string                  `json:"creatorUid"`
	Version      string                  `json:"version"`
	Account      string                  `json:"account,omitempty"`
	Application  string                  `json:"application,omitempty"`
	NamespaceUID kubeobserve.UID         `json:"namespaceUid,omitempty"`
	Material     *jobMaterialObservation `json:"material,omitempty"`
}

func (r jobObservationRequest) valid(creator string) bool {
	if r.CreatorUID != creator || !jwsv1.ValidJTI(creator) || !jwsv1.ValidJTI(r.ID) ||
		r.Version != jobplatform.ProtectedKindJobTemplateKubernetesVersion || (r.Material != nil) != (r.Kind == observeJobMaterial) {
		return false
	}
	switch r.Kind {
	case observeJobVersion:
		return r.Account == "" && r.Application == "" && r.NamespaceUID == ""
	case observeJobAdmission:
		return ids.IsValid(r.Account, "acc") && r.Application == "" && jwsv1.ValidJTI(string(r.NamespaceUID)) && string(r.NamespaceUID) != creator
	case observeJobProfile:
		return ids.IsValid(r.Account, "acc") && jwsv1.ValidApplicationID(r.Application) && r.NamespaceUID == ""
	case observeJobMaterial:
		return r.Account == "" && r.Application == "" && r.NamespaceUID == "" && r.Material.valid(creator)
	}
	return false
}

type jobMaterialObservation struct {
	Identity kubeobserve.ProfileIdentityQuery `json:"identity"`
	Digest   string                           `json:"digest"`
}

func (m jobMaterialObservation) valid(creator string) bool {
	q := m.Identity
	return workloaddelivery.ValidMaterialDigest(m.Digest) && q.ClusterID == "iori-kind" &&
		ids.IsValid(q.AccountID, "acc") && jwsv1.ValidApplicationID(q.ApplicationID) &&
		jwsv1.ValidJTI(string(q.NamespaceUID)) && jwsv1.ValidJTI(string(q.ServiceAccountUID)) &&
		q.NamespaceUID != q.ServiceAccountUID && q.NamespaceUID != kubeobserve.UID(creator) && q.ServiceAccountUID != kubeobserve.UID(creator)
}

func (m jobMaterialObservation) matches(material kubeobserve.DeliveryMaterial) bool {
	if len(material.Config) == 0 || len(material.OwnerCA) == 0 || len(material.KanameCA) != 0 ||
		len(material.VaultCA) != 0 || len(material.SigningKey) != 0 ||
		workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA) != m.Digest {
		return false
	}
	config, err := workloaddelivery.DecodeFileConfig(material.Config)
	if err != nil || config.Protected == nil {
		return false
	}
	scope, q := config.Delivery.Scope, m.Identity
	return scope.ClusterID == q.ClusterID && scope.AccountID == q.AccountID && scope.ApplicationID == q.ApplicationID &&
		scope.NamespaceUID == string(q.NamespaceUID) && scope.ServiceAccountUID == string(q.ServiceAccountUID)
}

type jobObservationReply struct {
	ID           string                               `json:"id"`
	Result       string                               `json:"result"`
	VersionUntil *time.Time                           `json:"versionUntil,omitempty"`
	Admission    *kubeobserve.JobAdmissionObservation `json:"admission,omitempty"`
	Identity     *kubeobserve.ProfileIdentityQuery    `json:"identity,omitempty"`
	Material     *jobMaterialObservation              `json:"material,omitempty"`
}

// Only the assignment controller constructs Kubernetes readers. The proxy
// cannot supply a URL, path, credential or an arbitrary resource selector.
func (o *jobInstallationObservations) answer(creator string,
	material func(context.Context, kubeobserve.ProfileIdentityQuery, string) (kubeobserve.DeliveryMaterial, error),
) func(context.Context, []byte) ([]byte, error) {
	return func(ctx context.Context, raw []byte) ([]byte, error) {
		var r jobObservationRequest
		if !decodeDatabaseOwnerPacket(raw, &r) || !r.valid(creator) {
			return nil, jobledger.ErrDenied
		}
		reply := jobObservationReply{ID: r.ID, Result: "ok"}
		var err error
		switch r.Kind {
		case observeJobVersion:
			var v jobVersionObservation
			v, err = o.currentVersion(ctx)
			reply.VersionUntil = &v.until
		case observeJobAdmission:
			var s kubeobserve.JobAdmissionSnapshot
			s, err = o.admission(ctx, r.Account, r.NamespaceUID)
			if err == nil {
				var facts kubeobserve.JobAdmissionObservation
				facts, err = s.Observation()
				reply.Admission = &facts
			}
		case observeJobProfile:
			var identity kubeobserve.ProfileIdentityQuery
			identity, err = o.identity(ctx, r.Account, r.Application)
			reply.Identity = &identity
		case observeJobMaterial:
			err = o.observeMaterial(ctx, *r.Material, material)
			if err == nil {
				reply.Material = r.Material
			}
		}
		if ctx.Err() != nil || o.ctx.Err() != nil {
			return nil, jobledger.ErrUnavailable
		}
		if err != nil {
			reply = jobObservationReply{ID: r.ID, Result: "unavailable"}
			if !errors.Is(err, jobledger.ErrUnavailable) && !errors.Is(err, kubeobserve.ErrUnavailable) &&
				!errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
				switch {
				case errors.Is(err, jobledger.ErrDenied), errors.Is(err, kubeobserve.ErrProfileIdentityMismatch):
					reply.Result = "denied"
				case errors.Is(err, jobledger.ErrStale):
					reply.Result = "stale"
				}
			}
		}
		return json.Marshal(reply)
	}
}

func (o *jobInstallationObservations) observeMaterial(ctx context.Context, expected jobMaterialObservation,
	read func(context.Context, kubeobserve.ProfileIdentityQuery, string) (kubeobserve.DeliveryMaterial, error),
) error {
	if read == nil {
		return jobledger.ErrUnavailable
	}
	if err := o.version(ctx); err != nil {
		return err
	}
	name := workloaddelivery.MaterialConfigMapName(expected.Digest)
	if name == "" {
		return jobledger.ErrDenied
	}
	material, err := read(ctx, expected.Identity, name)
	if versionErr := o.version(ctx); versionErr != nil {
		return versionErr
	}
	if err == nil && !expected.matches(material) {
		return jobledger.ErrDenied
	}
	return err
}

func jobPlanVersionVerifier(reader *kubeobserve.ProfileIdentityReader, expected string) func(context.Context) error {
	return func(ctx context.Context) error {
		err := reader.VerifyServerVersion(ctx, expected)
		if errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) {
			return jobledger.ErrDenied
		}
		return err
	}
}

// The same pinned controller-to-proxy client already publishes Job plans.
// All streams are opened by the controller and joined on shutdown.
func (j assignmentInstallationNativeJob) startObserving(ctx context.Context, endpoint ownerhttp.Config,
	source kubeobserve.ProfileIdentityConfig, reader *kubeobserve.ProfileIdentityReader,
) (func(), error) {
	if reader == nil || endpoint.ReadClientCertificate == nil || source.ClusterID != "iori-kind" ||
		j.KubernetesVersion != jobplatform.ProtectedKindJobTemplateKubernetesVersion ||
		!validMaterialPath(j.AdmissionCAFile) || j.AdmissionCAFile == j.PlanOwnerCertificate || !jwsv1.ValidJTI(j.PodCreatorUID) {
		return nil, jobledger.ErrDenied
	}
	ca, err := readMaterial(j.AdmissionCAFile, maxCertificateSize, false)
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	coverage, err := kubeobserve.NewNativeJobAdmissionCoverage(kubeobserve.NativeJobAdmissionCoverageConfig{
		Kubernetes: source, InstallationID: "iori-mvp", ServiceNamespace: "prt-iori", ServiceName: "iori-controller-native-create",
		CABundle: ca, CreatorUID: kubeobserve.UID(j.PodCreatorUID),
	})
	if err != nil {
		return nil, err
	}
	endpoint.Path = jobObservationPath
	endpoint.MinTLSVersion, endpoint.RequireHTTP2, endpoint.CancelDialWithRequest = tls.VersionTLS13, true, true
	endpoint.RequestLimit, endpoint.ResponseLimit = 8192, 8192
	if _, err := ownerhttp.New(endpoint); err != nil {
		return nil, err
	}
	live, cancel := context.WithCancel(ctx)
	observations, stop := startJobInstallationController(live, jobPlanVersionVerifier(reader, j.KubernetesVersion), coverage.Confirm, reader.ReadInstalledProfileIdentity)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer stop()
		if err := ownerhttp.RunObserver(live, endpoint, 8, observations.answer(j.PodCreatorUID, reader.ReadDeliveryMaterial)); err != nil && live.Err() == nil {
			slog.ErrorContext(live, "native Job controller stopped publishing installation observations")
		}
	}()
	return sync.OnceFunc(func() { cancel(); <-done }), nil
}

type jobInstallationAPI struct {
	creator string
	observe func(context.Context, []byte) ([]byte, error)
}

func (cfg NativeJobActivationConfig) observationAPI(ctx context.Context, pin [sha256.Size]byte) (*jobInstallationAPI, http.Handler, error) {
	if cfg.InstallationID != "iori-mvp" || cfg.ClusterID != "iori-kind" || !jwsv1.ValidJTI(cfg.PodCreatorUID) ||
		cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > 15*time.Second ||
		pin == ([sha256.Size]byte{}) {
		return nil, nil, jobledger.ErrDenied
	}
	queue := ownerhttp.NewObservationQueue(ctx)
	api := &jobInstallationAPI{creator: cfg.PodCreatorUID, observe: queue.Observe}
	handler := controllerObservationHandler(jobObservationPath, pin, queue)
	return api, handler, nil
}

func (a *jobInstallationAPI) query(ctx context.Context, r jobObservationRequest) (jobObservationReply, error) {
	var none jobObservationReply
	id, err := uuid.NewRandom()
	if err != nil {
		return none, jobledger.ErrUnavailable
	}
	r.ID, r.CreatorUID, r.Version = id.String(), a.creator, jobplatform.ProtectedKindJobTemplateKubernetesVersion
	if !r.valid(a.creator) {
		return none, jobledger.ErrDenied
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return none, jobledger.ErrDenied
	}
	raw, err := a.observe(ctx, payload)
	var reply jobObservationReply
	if err != nil || ctx.Err() != nil || !decodeDatabaseOwnerPacket(raw, &reply) || reply.ID != r.ID {
		return none, jobledger.ErrUnavailable
	}
	if reply.Result == "ok" {
		if (reply.VersionUntil != nil) != (r.Kind == observeJobVersion) || (reply.Identity != nil) != (r.Kind == observeJobProfile) ||
			(reply.Admission != nil) != (r.Kind == observeJobAdmission) || (reply.Material != nil) != (r.Kind == observeJobMaterial) {
			return none, jobledger.ErrUnavailable
		}
		return reply, nil
	}
	if reply.Identity == nil && reply.VersionUntil == nil && reply.Admission == nil && reply.Material == nil {
		switch reply.Result {
		case "denied":
			return none, jobledger.ErrDenied
		case "stale":
			return none, jobledger.ErrStale
		}
	}
	return none, jobledger.ErrUnavailable
}

func (a *jobInstallationAPI) version(ctx context.Context) error {
	reply, err := a.query(ctx, jobObservationRequest{Kind: observeJobVersion})
	if err != nil {
		return err
	}
	now := time.Now()
	if !now.Before(*reply.VersionUntil) || reply.VersionUntil.After(now.Add(3*time.Second)) {
		return jobledger.ErrUnavailable
	}
	return nil
}

func (a *jobInstallationAPI) admission(ctx context.Context, namespace string, uid kubeobserve.UID) (kubeobserve.JobAdmissionSnapshot, error) {
	var none kubeobserve.JobAdmissionSnapshot
	reply, err := a.query(ctx, jobObservationRequest{Kind: observeJobAdmission, Account: namespace, NamespaceUID: uid})
	if err != nil {
		return none, err
	}
	// The installed controller owns the webhook rules and CA. Bind its
	// observation to the SQL subject without re-evaluating the policy here.
	result, err := reply.Admission.Snapshot(kubeobserve.JobAdmissionActivation{
		InstallationID: "iori-mvp", ClusterID: "iori-kind", Namespace: namespace, NamespaceUID: string(uid), ProfileDigest: reply.Admission.ProfileDigest,
		CreatorName: kubeobserve.NativeJobPodCreator, CreatorUID: a.creator,
	})
	if err != nil || !result.Matches(namespace, uid) {
		return none, jobledger.ErrDenied
	}
	return result, nil
}

func (a *jobInstallationAPI) identity(ctx context.Context, account, application string) (kubeobserve.ProfileIdentityQuery, error) {
	var none kubeobserve.ProfileIdentityQuery
	reply, err := a.query(ctx, jobObservationRequest{Kind: observeJobProfile, Account: account, Application: application})
	if err != nil {
		return none, err
	}
	q := *reply.Identity
	if q.ClusterID != "iori-kind" || q.AccountID != account || q.ApplicationID != application ||
		!jwsv1.ValidJTI(string(q.NamespaceUID)) || !jwsv1.ValidJTI(string(q.ServiceAccountUID)) || q.NamespaceUID == q.ServiceAccountUID {
		return none, jobledger.ErrDenied
	}
	return q, nil
}

func (a *jobInstallationAPI) material(ctx context.Context, q kubeobserve.ProfileIdentityQuery, digest string) (bool, error) {
	expected := jobMaterialObservation{Identity: q, Digest: digest}
	reply, err := a.query(ctx, jobObservationRequest{Kind: observeJobMaterial, Material: &expected})
	if errors.Is(err, jobledger.ErrDenied) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if *reply.Material != expected {
		return false, jobledger.ErrUnavailable
	}
	return true, nil
}

func (a *jobInstallationAPI) Check(ctx context.Context, expected kubeobserve.ProfileIdentityQuery) error {
	current, err := a.identity(ctx, expected.AccountID, expected.ApplicationID)
	if err != nil {
		return err
	}
	if current != expected {
		return jobledger.ErrStale
	}
	return nil
}
