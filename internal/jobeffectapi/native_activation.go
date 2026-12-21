// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const NativeActivationPath = "/v1/activate-native-job-admission"

type NativeActivationConfig struct {
	InstallationID, ClusterID string
	OwnerID, TargetID         string
	ControllerID, PeerURI     string
	Timeout                   time.Duration
	ReadMigrationApproval     func(context.Context, NativeActivationQuery) (time.Time, error)
}

type NativeActivationPublisher interface {
	Activate(context.Context, string, kubeobserve.UID, jobledger.AdmitJobActivation, jobledger.AuthorizeJobActivation) (jobledger.JobActivationReceipt, error)
}

type NativeJobTargetReader interface {
	ReadJobTarget(context.Context, store.Address) (*ioriv1.ControllerTarget, error)
}

// NativeActivationQuery binds the controller's request for middleware coverage
// to the exact accepted active Job and the native Namespace lifetime.
type NativeActivationQuery struct {
	Gate              jobledger.Gate
	Key               jobledger.Key
	NamespaceUID      string
	DefinitionDigest  string
	MigrationApproval workloaddelivery.JobMigrationSelection
}

type nativeActivationRequest struct {
	Version           int                                    `json:"version"`
	RequestID         string                                 `json:"requestId"`
	ClusterID         string                                 `json:"clusterId"`
	OwnerID           string                                 `json:"ownerId"`
	TargetID          string                                 `json:"targetId"`
	ControllerID      string                                 `json:"controllerId"`
	Pair              pairWire                               `json:"pair"`
	Key               activeRunKey                           `json:"key"`
	NamespaceUID      string                                 `json:"namespaceUid"`
	DefinitionDigest  string                                 `json:"definitionDigest"`
	MigrationApproval workloaddelivery.JobMigrationSelection `json:"migrationApproval,omitzero"`
}

type nativeActivationReply struct {
	ActivationID  string `json:"activationId"`
	CreatorUID    string `json:"creatorUid"`
	ProfileDigest string `json:"profileDigest"`
	RequestDigest string `json:"requestDigest"`
	RequestID     string `json:"requestId"`
	Version       int    `json:"version"`
}

func (r nativeActivationRequest) valid() bool {
	a := r.Key.Address
	return r.Version == version && jwsv1.ValidJTI(r.RequestID) && r.Key.InstallationID == "iori-mvp" && r.ClusterID == "iori-kind" &&
		r.TargetID == "native-jobs" && jwsv1.ValidID(r.OwnerID) && ids.IsValid(r.ControllerID, "sva") &&
		ids.IsValid(a.AccountID, "acc") && ids.IsValid(a.ProjectID, "prj") && jwsv1.ValidApplicationID(a.ApplicationID) &&
		jwsv1.ValidEnvironmentID(a.EnvironmentID) && namePattern.MatchString(r.Key.ComponentID) && jwsv1.ValidID(r.Key.RunKey) &&
		jwsv1.ValidJTI(r.NamespaceUID) && r.Pair.Generation == 1 && r.Pair.Revision > 0 &&
		digestPattern.MatchString(r.Pair.TargetsDigest) && digestPattern.MatchString(r.DefinitionDigest) &&
		(r.MigrationApproval.IsZero() || r.MigrationApproval.Valid())
}

func (r nativeActivationRequest) matchesConfig(c NativeActivationConfig) bool {
	return r.Key.InstallationID == c.InstallationID && r.ClusterID == c.ClusterID && r.OwnerID == c.OwnerID &&
		r.TargetID == c.TargetID && r.ControllerID == c.ControllerID
}

func (r nativeActivationRequest) query() NativeActivationQuery {
	address := store.Address(r.Key.Address)
	return NativeActivationQuery{
		Gate: jobledger.Gate{Scope: jobledger.Scope{InstallationID: r.Key.InstallationID, OwnerID: r.OwnerID, TargetID: r.TargetID,
			Address: address}, Pair: jobledger.Pair{Generation: int64(r.Pair.Generation), Revision: int64(r.Pair.Revision),
			TargetsDigest: r.Pair.TargetsDigest}, ControllerID: r.ControllerID, Open: true},
		Key:          jobledger.Key{InstallationID: r.Key.InstallationID, Address: address, ComponentID: r.Key.ComponentID, RunKey: r.Key.RunKey},
		NamespaceUID: r.NamespaceUID, DefinitionDigest: r.DefinitionDigest, MigrationApproval: r.MigrationApproval,
	}
}

// NewNativeActivationHandler is installed on the existing proxy mTLS port.
// The runtime proxy reads the exact accepted placement independently on both
// sides of the Kubernetes and SQL/WAL activation.
func NewNativeActivationHandler(cfg NativeActivationConfig, targets NativeJobTargetReader, publisher NativeActivationPublisher) (http.Handler, error) {
	if cfg.InstallationID != "iori-mvp" || cfg.ClusterID != "iori-kind" || cfg.TargetID != "native-jobs" || !jwsv1.ValidID(cfg.OwnerID) ||
		!ids.IsValid(cfg.ControllerID, "sva") || !ownerhttp.ValidPeerURI(cfg.PeerURI) || cfg.Timeout <= 0 || cfg.Timeout > 15*time.Second ||
		targets == nil || publisher == nil {
		return nil, jobledger.ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.RequestURI != NativeActivationPath || r.URL.EscapedPath() != NativeActivationPath || r.URL.ForceQuery || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost || !jsonRequest(r.Header.Values("Content-Type")) || len(r.Header.Values("Content-Encoding")) != 0 ||
			len(r.Header.Values("X-Vault-Token")) != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 ||
			len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.Trailer) != 0 {
			fail(w, jobledger.ErrInvalid)
			return
		}
		if !nativeActivationPeer(r, cfg.PeerURI) {
			fail(w, jobledger.ErrDenied)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), cfg.Timeout)
		defer cancel()
		deadline, _ := ctx.Deadline()
		_ = http.NewResponseController(w).SetReadDeadline(deadline)
		var request nativeActivationRequest
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxActiveRunBody))
		if err != nil || len(r.Trailer) != 0 || !jwsv1.DecodeCanonical(body, &request) || !request.valid() {
			fail(w, jobledger.ErrInvalid)
			return
		}
		if !request.matchesConfig(cfg) || !nativeActivationPeer(r, cfg.PeerURI) || ctx.Err() != nil {
			fail(w, jobledger.ErrDenied)
			return
		}
		query := request.query()
		readTarget := func(ctx context.Context) (*ioriv1.ControllerTarget, error) {
			target, err := targets.ReadJobTarget(ctx, query.Key.Address)
			if err != nil || ctx.Err() != nil || !matchesNativeActivationTarget(target, request) {
				return nil, jobledger.ErrDenied
			}
			return target, nil
		}
		admit := func(ctx context.Context) error {
			_, err := readTarget(ctx)
			return err
		}
		confirm := func(ctx context.Context, coverage kubeobserve.JobAdmissionActivation) (jobledger.JobActivationPlan, error) {
			var empty jobledger.JobActivationPlan
			if coverage.InstallationID != cfg.InstallationID || coverage.ClusterID != cfg.ClusterID || coverage.Namespace != request.Key.Address.AccountID ||
				coverage.NamespaceUID != request.NamespaceUID || !digestPattern.MatchString(coverage.ProfileDigest) ||
				coverage.CreatorName != kubeobserve.NativeJobPodCreator || !jwsv1.ValidJTI(coverage.CreatorUID) {
				return empty, jobledger.ErrDenied
			}
			target, err := readTarget(ctx)
			if err != nil {
				return empty, err
			}
			plan := jobledger.JobActivationPlan{Gate: query.Gate, Key: query.Key, DefinitionDigest: query.DefinitionDigest}
			declared := target.GetCurrent().GetSpec().GetComponents()[0].GetDatabaseMigration()
			if declared == nil {
				if !query.MigrationApproval.IsZero() {
					return empty, jobledger.ErrDenied
				}
				return plan, nil
			}
			if !query.MigrationApproval.Valid() || cfg.ReadMigrationApproval == nil {
				return empty, jobledger.ErrDenied
			}
			expires, err := cfg.ReadMigrationApproval(ctx, query)
			if err != nil || ctx.Err() != nil || !time.Now().Before(expires) {
				return empty, jobledger.ErrDenied
			}
			plan.DecisionID, plan.ApprovalDigest, plan.ExpiresAt = query.MigrationApproval.DecisionID, query.MigrationApproval.ApprovalDigest, expires.UTC()
			return plan, nil
		}
		result, err := publisher.Activate(ctx, request.Key.Address.AccountID, kubeobserve.UID(request.NamespaceUID), admit, confirm)
		if err != nil || ctx.Err() != nil || !jwsv1.ValidJTI(result.ID) || !nativeActivationPeer(r, cfg.PeerURI) {
			fail(w, jobledger.ErrUnavailable)
			return
		}
		reply := nativeActivationReply{Version: version, RequestID: request.RequestID, ActivationID: result.ID,
			CreatorUID: result.Admission.CreatorUID, ProfileDigest: result.Admission.ProfileDigest,
			RequestDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(body))}
		encoded, err := json.Marshal(reply)
		if err != nil || ctx.Err() != nil {
			fail(w, jobledger.ErrUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(encoded)
	}), nil
}

func nativeActivationPeer(r *http.Request, peer string) bool {
	return r.TLS != nil && r.TLS.Version == tls.VersionTLS13 && ownerhttp.PeerValidAt(*r.TLS, time.Now()) &&
		ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], peer)
}

func matchesNativeActivationTarget(target *ioriv1.ControllerTarget, request nativeActivationRequest) bool {
	summary, current := target.GetTarget(), target.GetCurrent()
	a := summary.GetAddress()
	identity := target.GetLiveWorkloadIdentity()
	expires := identity.GetExpiresAt()
	if request.Key.Address != (activeRunAddress{AccountID: a.GetAccountId(), ProjectID: a.GetProjectId(), ApplicationID: a.GetApplicationId(),
		EnvironmentID: a.GetEnvironmentId()}) || summary.GetMode() != "active" || target.GetPlanState() != "usable" ||
		summary.GetGeneration() != int64(request.Pair.Generation) || summary.GetRevision() != int64(request.Pair.Revision) ||
		current.GetRevision() != summary.GetRevision() || target.GetProtectedTargetsDigest() != request.Pair.TargetsDigest ||
		identity.GetClusterId() != request.ClusterID || expires == nil || expires.CheckValid() != nil || !time.Now().Before(expires.AsTime()) {
		return false
	}
	protected, components, fingerprints := target.GetProtectedTargets(), current.GetSpec().GetComponents(), current.GetComponentFingerprints()
	return len(protected) == 1 && protected[0].GetKind() == "jobs" && protected[0].GetTargetId() == request.TargetID &&
		len(components) == 1 && components[0].GetKind() == "job" && components[0].GetComponentId() == request.Key.ComponentID &&
		components[0].GetRunKey() == request.Key.RunKey && len(current.GetSpec().GetDatabaseRequests()) == 0 &&
		len(fingerprints) == 1 && fingerprints[0].GetComponentId() == request.Key.ComponentID && fingerprints[0].GetFingerprint() == request.DefinitionDigest
}

type NativeActivationClient struct {
	owner     *ownerhttp.Client
	clusterID string
}

func NewNativeActivationClient(transport ownerhttp.Config, clusterID string) (*NativeActivationClient, error) {
	if clusterID != "iori-kind" || (transport.Path != "" && transport.Path != NativeActivationPath) || transport.Timeout <= 0 ||
		transport.Timeout > 15*time.Second {
		return nil, jobledger.ErrInvalid
	}
	transport.Path, transport.RequestLimit, transport.ResponseLimit = NativeActivationPath, maxActiveRunBody, 1024
	transport.MinTLSVersion = tls.VersionTLS13
	owner, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return &NativeActivationClient{owner: owner, clusterID: clusterID}, nil
}

func (c *NativeActivationClient) Activate(ctx context.Context, q NativeActivationQuery) (jobledger.JobActivationReceipt, error) {
	var empty jobledger.JobActivationReceipt
	if c == nil || ctx == nil || ctx.Err() != nil || !q.Gate.Open || q.Gate.Scope.Address != q.Key.Address || q.Gate.Scope.InstallationID != q.Key.InstallationID {
		return empty, jobledger.ErrInvalid
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return empty, jobledger.ErrUnavailable
	}
	request := nativeActivationRequest{Version: version, RequestID: id.String(), ClusterID: c.clusterID,
		OwnerID: q.Gate.Scope.OwnerID, TargetID: q.Gate.Scope.TargetID, ControllerID: q.Gate.ControllerID,
		Pair:         pairWire{Generation: decimal(q.Gate.Pair.Generation), Revision: decimal(q.Gate.Pair.Revision), TargetsDigest: q.Gate.Pair.TargetsDigest},
		Key:          activeRunKey{InstallationID: q.Key.InstallationID, Address: activeRunAddress(q.Key.Address), ComponentID: q.Key.ComponentID, RunKey: q.Key.RunKey},
		NamespaceUID: q.NamespaceUID, DefinitionDigest: q.DefinitionDigest, MigrationApproval: q.MigrationApproval}
	if !request.valid() {
		return empty, jobledger.ErrInvalid
	}
	body, err := json.Marshal(request)
	if err != nil {
		return empty, jobledger.ErrUnavailable
	}
	body, err = jcs.Transform(body)
	if err != nil {
		return empty, jobledger.ErrUnavailable
	}
	response, err := c.owner.Post(ctx, body)
	var reply nativeActivationReply
	if err != nil || ctx.Err() != nil || !jwsv1.DecodeCanonical(response, &reply) || reply.Version != version || reply.RequestID != request.RequestID ||
		reply.RequestDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(body)) ||
		!jwsv1.ValidJTI(reply.ActivationID) || !digestPattern.MatchString(reply.ProfileDigest) || !jwsv1.ValidJTI(reply.CreatorUID) {
		return empty, jobledger.ErrUnavailable
	}
	return jobledger.JobActivationReceipt{ID: reply.ActivationID, Admission: kubeobserve.JobAdmissionActivation{
		InstallationID: q.Key.InstallationID, ClusterID: c.clusterID, Namespace: q.Key.Address.AccountID, NamespaceUID: q.NamespaceUID,
		ProfileDigest: reply.ProfileDigest, CreatorName: kubeobserve.NativeJobPodCreator, CreatorUID: reply.CreatorUID}}, nil
}
