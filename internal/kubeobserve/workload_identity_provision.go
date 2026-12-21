// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/google/uuid"
)

const (
	WorkloadIdentityIntentAnnotation       = "iori.pro-robotech.io/workload-identity-intent"
	WorkloadIdentityNamespaceUIDAnnotation = "iori.pro-robotech.io/workload-identity-namespace-uid"
)

var (
	ErrWorkloadIdentityOccupied    = errors.New("the exact Kubernetes workload identity name already exists")
	ErrWorkloadIdentityMismatch    = errors.New("the Kubernetes workload identity differs from its recorded creation")
	ErrWorkloadIdentityUnconfirmed = fmt.Errorf("%w: Kubernetes workload identity CREATE unconfirmed", ErrUnavailable)
)

// WorkloadIdentityKey identifies a durable Namespace or ServiceAccount record.
// An empty ApplicationID identifies the shared Account Namespace.
type WorkloadIdentityKey struct {
	ClusterID     string `json:"clusterId"`
	AccountID     string `json:"accountId"`
	ApplicationID string `json:"applicationId,omitempty"`
}

// WorkloadIdentityRecord reserves a single dispatch. An empty UID means its
// outcome is unknown. A nonempty UID identifies the immutable native lifetime.
type WorkloadIdentityRecord struct {
	Binding  string                 `json:"binding"`
	AuditID  string                 `json:"auditId"`
	Marker   string                 `json:"marker"`
	UID      UID                    `json:"uid,omitempty"`
	Prepared PreparedWorkloadCreate `json:"prepared,omitzero"`
	// AdmissionRequired is frozen before dispatch. Older attempts without this
	// guarantee can never be retired by the absence of an admission witness.
	AdmissionRequired bool `json:"admissionRequired,omitempty"`
}

// WorkloadIdentityJournal is implemented by the controller's protected durable
// journal. Load returns a snapshot, or nil for an unused key. CompareAndSwap
// compares by value, atomically persists the change, and reports success only
// after durability is confirmed. A nil previous record means absent. A nil
// next record releases an unsent attempt or an expired attempt whose admission
// was durably excluded and whose exact object was confirmed absent.
// Keep the same journal for the lifetime of the installed cluster identity.
type WorkloadIdentityJournal interface {
	LoadWorkloadIdentity(ctx context.Context, key WorkloadIdentityKey) (*WorkloadIdentityRecord, error)
	CompareAndSwapWorkloadIdentity(ctx context.Context, key WorkloadIdentityKey, previous, next *WorkloadIdentityRecord) (bool, error)
}

// WorkloadIdentityProvisionerConfig pins the native cluster and the installed
// Kubernetes credential. Grant GET and CREATE for Namespaces and application
// ServiceAccounts. Fail-closed admission must constrain and authenticate the
// writer, protect the creation annotations and Namespace lifetimes, and
// require the live parent Namespace UID on ServiceAccount CREATE.
type WorkloadIdentityProvisionerConfig struct {
	ProfileIdentityConfig
	Journal      WorkloadIdentityJournal
	Audit        WorkloadIdentityCreateAudit
	ReadWitness  ReadCreateWitness
	CloseExpired CloseExpiredCreate
}

// ReadCreateWitness reads the admitted candidate UID for exactly this preparation.
type ReadCreateWitness func(context.Context, PreparedWorkloadCreate) (UID, error)

// CloseExpiredCreate can succeed only after permanently excluding an Allow
// for this exact expired request. It competes atomically with the positive
// witness. Absence of a witness or of the Kubernetes object alone is insufficient.
type CloseExpiredCreate func(context.Context, PreparedWorkloadCreate) error

type WorkloadIdentityProvisioner struct {
	native       *ProfileIdentityReader
	journal      WorkloadIdentityJournal
	audit        WorkloadIdentityCreateAudit
	readWitness  ReadCreateWitness
	closeExpired CloseExpiredCreate
}

func NewWorkloadIdentityProvisioner(cfg WorkloadIdentityProvisionerConfig) (*WorkloadIdentityProvisioner, error) {
	if !jwsv1.ValidID(cfg.ClusterID) || cfg.Journal == nil || !cfg.Audit.valid() ||
		(cfg.CloseExpired != nil && cfg.ReadWitness == nil) {
		return nil, ErrInvalidConfig
	}
	native, err := NewProfileIdentityReader(cfg.ProfileIdentityConfig)
	if err != nil {
		return nil, err
	}
	return &WorkloadIdentityProvisioner{native: native, journal: cfg.Journal, audit: cfg.Audit,
		readWitness: cfg.ReadWitness, closeExpired: cfg.CloseExpired}, nil
}

// WorkloadIdentityQuery names the canonical Account and Application obtained
// from the trusted Iori target. Namespace and ServiceAccount names follow
// those IDs exactly.
type WorkloadIdentityQuery struct {
	AccountID     string
	ApplicationID string
	// CreateScope arms native admission for a new identity. A present scope
	// binds the dispatch to the exact accepted ordinary workload target.
	CreateScope PreparedWorkloadCreateScope
}

// Ensure obtains both exact native lifetimes. authorize must verify the
// current Iori target and authority to provision for it on every call. It
// runs before reading, immediately before an outbound CREATE, and before the
// final result. A later effect must check its own live target and identities.
func (p *WorkloadIdentityProvisioner) Ensure(parent context.Context, query WorkloadIdentityQuery,
	authorize func(context.Context) error,
) (ProfileIdentityQuery, error) {
	if p == nil || p.native == nil || parent == nil || authorize == nil {
		return ProfileIdentityQuery{}, ErrInvalidConfig
	}
	if !nameform.OK(query.AccountID) || !jwsv1.ValidApplicationID(query.ApplicationID) {
		return ProfileIdentityQuery{}, ErrInvalidProfileIdentityQuery
	}
	if scope := query.CreateScope; (p.readWitness != nil || scope != (PreparedWorkloadCreateScope{})) &&
		(!scope.valid() || scope.Address.AccountID != query.AccountID || scope.Address.ApplicationID != query.ApplicationID) {
		return ProfileIdentityQuery{}, ErrInvalidConfig
	}
	// Namespace and ServiceAccount each require their own live authorization,
	// admission round trip and readback. Both stay within the caller's deadline.
	namespace := nativeWorkloadNamespace(p.native.clusterID, query.AccountID)
	nsRecord, err := func() (WorkloadIdentityRecord, error) {
		ctx, cancel := context.WithTimeout(parent, p.native.timeout)
		defer cancel()
		if err := authorize(ctx); err != nil {
			return WorkloadIdentityRecord{}, err
		}
		credential, err := readCredential(ctx, p.native.credentials)
		if err != nil {
			return WorkloadIdentityRecord{}, err
		}
		return p.ensureResource(ctx, credential, namespace, query.CreateScope, authorize)
	}()
	if err != nil {
		return ProfileIdentityQuery{}, err
	}
	ctx, cancel := context.WithTimeout(parent, p.native.timeout)
	defer cancel()
	credential, err := readCredential(ctx, p.native.credentials)
	if err != nil {
		return ProfileIdentityQuery{}, err
	}
	account := namespace.serviceAccount(query.ApplicationID, nsRecord.UID)
	saRecord, err := p.ensureResource(ctx, credential, account, query.CreateScope, func(ctx context.Context) error {
		if err := p.confirm(ctx, credential, namespace, nsRecord); err != nil {
			return err
		}
		return authorize(ctx)
	})
	if err != nil {
		return ProfileIdentityQuery{}, err
	}
	if err := p.confirm(ctx, credential, namespace, nsRecord); err != nil {
		return ProfileIdentityQuery{}, err
	}
	if err := authorize(ctx); err != nil {
		return ProfileIdentityQuery{}, err
	}
	if ctx.Err() != nil {
		return ProfileIdentityQuery{}, unavailable(ctx)
	}
	return ProfileIdentityQuery{ClusterID: account.key.ClusterID, AccountID: account.key.AccountID, ApplicationID: account.key.ApplicationID,
		NamespaceUID: nsRecord.UID, ServiceAccountUID: saRecord.UID}, nil
}

// ReadConfirmed reads the protected native identity of an already enrolled
// application. It verifies the admitted creation and current lifetime of
// both objects without provisioning or completing an outstanding CREATE.
func (p *WorkloadIdentityProvisioner) ReadConfirmed(ctx context.Context, account, application string) (ProfileIdentityQuery, error) {
	var empty ProfileIdentityQuery
	if p == nil || p.native == nil || p.readWitness == nil || ctx == nil {
		return empty, ErrInvalidConfig
	}
	if !nameform.OK(account) || !jwsv1.ValidApplicationID(application) {
		return empty, ErrInvalidProfileIdentityQuery
	}
	ctx, cancel := context.WithTimeout(ctx, p.native.timeout)
	defer cancel()
	credential, err := readCredential(ctx, p.native.credentials)
	if err != nil {
		return empty, err
	}
	namespace := nativeWorkloadNamespace(p.native.clusterID, account)
	ns, err := p.readConfirmedResource(ctx, credential, namespace)
	if err != nil {
		return empty, err
	}
	sa, err := p.readConfirmedResource(ctx, credential, namespace.serviceAccount(application, ns.UID))
	if err != nil {
		return empty, err
	}
	if err := p.confirm(ctx, credential, namespace, ns); err != nil {
		return empty, err
	}
	if ctx.Err() != nil {
		return empty, unavailable(ctx)
	}
	return ProfileIdentityQuery{ClusterID: p.native.clusterID, AccountID: account, ApplicationID: application,
		NamespaceUID: ns.UID, ServiceAccountUID: sa.UID}, nil
}

type workloadIdentityResource struct {
	key                             WorkloadIdentityKey
	kind, resource, name, namespace string
	collection                      string
	parentUID                       UID
}

func nativeWorkloadNamespace(cluster, account string) workloadIdentityResource {
	return workloadIdentityResource{
		key: WorkloadIdentityKey{ClusterID: cluster, AccountID: account}, kind: "Namespace",
		resource: "namespaces", name: account, collection: "/api/v1/namespaces",
	}
}

func (r workloadIdentityResource) serviceAccount(application string, namespaceUID UID) workloadIdentityResource {
	key := r.key
	key.ApplicationID = application
	return workloadIdentityResource{key: key, kind: "ServiceAccount", resource: "serviceaccounts",
		name: application, namespace: r.name, parentUID: namespaceUID, collection: r.objectPath() + "/serviceaccounts"}
}

func (r workloadIdentityResource) objectPath() string { return r.collection + "/" + r.name }

func (r workloadIdentityResource) binding(origin string) string {
	material := strings.Join([]string{
		"iori/workload-identity/v1", origin, r.key.ClusterID, r.key.AccountID, r.key.ApplicationID, string(r.parentUID),
	}, "\x00")
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(material)))
}

func (p *WorkloadIdentityProvisioner) ensureResource(ctx context.Context, credential string, resource workloadIdentityResource,
	scope PreparedWorkloadCreateScope, authorize func(context.Context) error,
) (WorkloadIdentityRecord, error) {
	current, err := p.journal.LoadWorkloadIdentity(ctx, resource.key)
	if err != nil {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
	}
	binding := resource.binding(p.native.origin.String())
	if current != nil {
		confirmed, err := p.readRecorded(ctx, credential, resource, binding, *current)
		if !errors.Is(err, ErrWorkloadIdentityUnconfirmed) || current.UID != "" ||
			p.readWitness == nil || p.closeExpired == nil || !resource.matchesExpired(*current, scope) {
			return confirmed, err
		}
		if err := authorize(ctx); err != nil {
			return WorkloadIdentityRecord{}, err
		}
		if ctx.Err() != nil || p.closeExpired(ctx, current.Prepared) != nil {
			return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
		}
	}
	raw, status, err := p.read(ctx, credential, resource)
	if err != nil {
		return WorkloadIdentityRecord{}, err
	}
	if status == http.StatusOK {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityOccupied
	}
	if !errors.Is(resource.notFound(raw), ErrProfileIdentityMismatch) {
		return WorkloadIdentityRecord{}, ErrInvalidResponse
	}

	if current != nil {
		// Never resend a request. Only the caller that retired this exact,
		// definitively unadmitted attempt can proceed to a fresh reservation.
		released, err := p.journal.CompareAndSwapWorkloadIdentity(ctx, resource.key, current, nil)
		if err != nil || !released {
			return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
		}
	}
	attempt, err := newWorkloadIdentityRecord(binding)
	if err != nil {
		return WorkloadIdentityRecord{}, err
	}
	req, body, err := p.createRequest(ctx, credential, resource, attempt)
	if err != nil {
		return WorkloadIdentityRecord{}, err
	}
	if scope != (PreparedWorkloadCreateScope{}) {
		if err := authorize(ctx); err != nil {
			return WorkloadIdentityRecord{}, err
		}
		key := PreparedWorkloadCreateKey{ClusterID: resource.key.ClusterID, Kind: resource.kind,
			Namespace: resource.namespace, Name: resource.name, Marker: attempt.Marker}
		attempt.Prepared, err = prepareWorkloadCreate(ctx, key, scope, resource.parentUID, "", attempt.AuditID, credential, body)
		if err != nil {
			return WorkloadIdentityRecord{}, err
		}
		attempt.AdmissionRequired = p.readWitness != nil
		req.Header.Set("User-Agent", nativecreate.FieldManager)
	}
	// Publish the complete preparation and the admission mode atomically.
	// A crash before this CAS has no effect. After it even a lost acknowledgement
	// leaves the exact request needed to recover or exclude a late Allow.
	won, err := p.journal.CompareAndSwapWorkloadIdentity(ctx, resource.key, nil, &attempt)
	if err != nil || !won {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
	}
	err = authorize(ctx)
	if err != nil || ctx.Err() != nil {
		// This call owns the reservation and has never passed the request to
		// the transport. Use a bounded context even when its caller canceled.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.native.timeout)
		defer cancel()
		_, _ = p.journal.CompareAndSwapWorkloadIdentity(cleanup, resource.key, &attempt, nil)
		if err != nil {
			return WorkloadIdentityRecord{}, err
		}
		return WorkloadIdentityRecord{}, unavailable(ctx)
	}
	uid, err := p.create(req, resource, attempt.Marker)
	if err != nil {
		return WorkloadIdentityRecord{}, err
	}
	return p.complete(ctx, credential, resource, attempt, uid)
}

func (r workloadIdentityResource) matchesExpired(record WorkloadIdentityRecord, scope PreparedWorkloadCreateScope) bool {
	prepared := record.Prepared
	key := PreparedWorkloadCreateKey{ClusterID: r.key.ClusterID, Kind: r.kind,
		Namespace: r.namespace, Name: r.name, Marker: record.Marker}
	if !record.AdmissionRequired || prepared.Key != key || prepared.AuditID != record.AuditID ||
		prepared.NamespaceUID != r.parentUID || prepared.ExpiresUnix > time.Now().Unix() || !prepared.Valid() || !scope.valid() {
		return false
	}
	// Close only the frozen old attempt. The new attempt has its own live
	// authorization, even when another environment needs the same parent.
	before := prepared.Scope
	if before.InstallationID != scope.InstallationID || before.ControllerID != scope.ControllerID ||
		before.Address.AccountID != scope.Address.AccountID {
		return false
	}
	if r.kind == "ServiceAccount" && (before.Address.ProjectID != scope.Address.ProjectID ||
		before.Address.ApplicationID != scope.Address.ApplicationID) {
		return false
	}
	if before.Address.EnvironmentID != scope.Address.EnvironmentID {
		return true
	}
	return before == scope || before.Address == scope.Address && before.TargetID == scope.TargetID &&
		before.Generation == scope.Generation && before.TargetsDigest == scope.TargetsDigest && before.Revision < scope.Revision
}

func newWorkloadIdentityRecord(binding string) (WorkloadIdentityRecord, error) {
	auditID, err := uuid.NewRandom()
	if err != nil {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
	}
	var nonce [sha256.Size]byte
	rand.Read(nonce[:])
	material := strings.Join([]string{binding, auditID.String(), string(nonce[:])}, "\x00")
	marker := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(material)))
	return WorkloadIdentityRecord{Binding: binding, AuditID: auditID.String(), Marker: marker}, nil
}

func (p *WorkloadIdentityProvisioner) readRecorded(ctx context.Context, credential string, resource workloadIdentityResource,
	binding string, record WorkloadIdentityRecord,
) (WorkloadIdentityRecord, error) {
	if record.Binding != binding || !jwsv1.ValidJTI(record.AuditID) || !validWorkloadMarker(record.Marker, "sha256:") ||
		(record.UID != "" && !jwsv1.ValidID(string(record.UID))) {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityMismatch
	}
	if record.UID != "" {
		if err := p.confirm(ctx, credential, resource, record); err != nil {
			return WorkloadIdentityRecord{}, err
		}
		return record, nil
	}
	if p.readWitness != nil {
		return p.complete(ctx, credential, resource, record, "")
	}
	uid := p.audit.recover(ctx, resource, record)
	if uid == "" {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
	}
	return p.complete(ctx, credential, resource, record, uid)
}

func (p *WorkloadIdentityProvisioner) readConfirmedResource(ctx context.Context, credential string,
	resource workloadIdentityResource,
) (WorkloadIdentityRecord, error) {
	record, err := p.journal.LoadWorkloadIdentity(ctx, resource.key)
	if err != nil || record == nil || !record.AdmissionRequired || record.UID == "" {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
	}
	prepared := record.Prepared
	expected := PreparedWorkloadCreateKey{ClusterID: resource.key.ClusterID, Kind: resource.kind,
		Namespace: resource.namespace, Name: resource.name, Marker: record.Marker}
	if !prepared.Valid() || prepared.Key != expected || prepared.NamespaceUID != resource.parentUID ||
		prepared.AuditID != record.AuditID {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityMismatch
	}
	uid, err := p.readWitness(ctx, prepared)
	if err != nil || uid != record.UID {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
	}
	return p.readRecorded(ctx, credential, resource, resource.binding(p.native.origin.String()), *record)
}

func (p *WorkloadIdentityProvisioner) complete(ctx context.Context, credential string, resource workloadIdentityResource,
	attempt WorkloadIdentityRecord, uid UID,
) (WorkloadIdentityRecord, error) {
	if p.readWitness != nil {
		admitted, err := p.readWitness(ctx, attempt.Prepared)
		if err != nil || admitted == "" || (uid != "" && admitted != uid) {
			return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
		}
		uid = admitted
	}
	record := attempt
	record.UID = uid
	if err := p.confirm(ctx, credential, resource, record); err != nil {
		return WorkloadIdentityRecord{}, err
	}
	won, err := p.journal.CompareAndSwapWorkloadIdentity(ctx, resource.key, &attempt, &record)
	if err != nil {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
	}
	if !won {
		// A concurrent recovery can have confirmed the same lifetime.
		current, err := p.journal.LoadWorkloadIdentity(ctx, resource.key)
		if err != nil || current == nil || *current != record {
			return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
		}
	}
	return record, nil
}

func (p *WorkloadIdentityProvisioner) read(ctx context.Context, credential string, resource workloadIdentityResource) ([]byte, int, error) {
	endpoint := p.native.origin
	endpoint.Path = resource.objectPath()
	return readKubernetesJSONResponse(ctx, p.native.http, endpoint, credential, maxPageBytes, true)
}

func (r workloadIdentityResource) notFound(raw []byte) error {
	return profileNotFound(raw, profileIdentityResource{resource: r.resource, name: r.name})
}

func (p *WorkloadIdentityProvisioner) confirm(ctx context.Context, credential string, resource workloadIdentityResource,
	record WorkloadIdentityRecord,
) error {
	raw, status, err := p.read(ctx, credential, resource)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		if !errors.Is(resource.notFound(raw), ErrProfileIdentityMismatch) {
			return ErrInvalidResponse
		}
		return ErrWorkloadIdentityMismatch
	}
	if uid, err := resource.liveUID(raw, record.Marker); err != nil || uid != record.UID {
		return ErrWorkloadIdentityMismatch
	}
	return nil
}

func (p *WorkloadIdentityProvisioner) createRequest(ctx context.Context, credential string, resource workloadIdentityResource,
	attempt WorkloadIdentityRecord,
) (*http.Request, []byte, error) {
	annotations := map[string]string{WorkloadIdentityIntentAnnotation: attempt.Marker}
	metadata := map[string]any{"name": resource.name, "annotations": annotations}
	object := map[string]any{"apiVersion": "v1", "kind": resource.kind, "metadata": metadata}
	if resource.parentUID != "" {
		metadata["namespace"] = resource.namespace
		annotations[WorkloadIdentityNamespaceUIDAnnotation] = string(resource.parentUID)
		object["automountServiceAccountToken"] = false
	}
	body, err := json.Marshal(object)
	if err != nil {
		return nil, nil, ErrInvalidConfig
	}
	endpoint := p.native.origin
	endpoint.Path = resource.collection
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, nil, ErrInvalidConfig
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Audit-ID", attempt.AuditID)
	return req, body, nil
}

func (p *WorkloadIdentityProvisioner) create(req *http.Request, resource workloadIdentityResource, marker string) (UID, error) {
	resp, err := p.native.http.Do(req)
	if err != nil {
		return "", ErrWorkloadIdentityUnconfirmed
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		return "", ErrWorkloadIdentityOccupied
	}
	if resp.StatusCode != http.StatusCreated || !kubernetesJSONContent(resp) || resp.ContentLength > maxPageBytes {
		return "", ErrWorkloadIdentityUnconfirmed
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
	if err != nil || len(raw) > maxPageBytes || req.Context().Err() != nil {
		return "", ErrWorkloadIdentityUnconfirmed
	}
	uid, err := resource.liveUID(raw, marker)
	if err != nil {
		return "", ErrWorkloadIdentityUnconfirmed
	}
	return uid, nil
}

func (r workloadIdentityResource) liveUID(raw []byte, marker string) (UID, error) {
	identity, err := decodeCoreIdentity(raw, r.kind)
	if err != nil || !jwsv1.ValidID(string(identity.uid)) || identity.deletionTimestamp != nil || !r.provenance(raw, marker) {
		return "", ErrWorkloadIdentityMismatch
	}
	if r.parentUID == "" {
		var status json.RawMessage
		var phase string
		if readObject(raw, map[string]any{"status": &status}) != nil ||
			readObject(status, map[string]any{"phase": &phase}) != nil || phase != "Active" {
			return "", ErrWorkloadIdentityMismatch
		}
	}
	return identity.uid, nil
}

func (r workloadIdentityResource) provenance(raw []byte, marker string) bool {
	var kind, version, name, namespace, actualMarker string
	var parentUID UID
	var metadata, annotations json.RawMessage
	var ownerReferences, secrets, imagePullSecrets []json.RawMessage
	var automount *bool
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"apiVersion": &version, "kind": &kind, "metadata": &metadata, "automountServiceAccountToken": &automount,
		"secrets": &secrets, "imagePullSecrets": &imagePullSecrets,
	}) != nil || kind != r.kind || version != "v1" ||
		readObject(metadata, map[string]any{
			"name": &name, "namespace": &namespace, "annotations": &annotations, "ownerReferences": &ownerReferences,
		}) != nil || name != r.name || namespace != r.namespace || len(ownerReferences) != 0 ||
		readObject(annotations, map[string]any{
			WorkloadIdentityIntentAnnotation: &actualMarker, WorkloadIdentityNamespaceUIDAnnotation: &parentUID,
		}) != nil || actualMarker != marker || parentUID != r.parentUID {
		return false
	}
	return r.parentUID == "" || (automount != nil && !*automount && len(secrets) == 0 && len(imagePullSecrets) == 0)
}
