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
	"unicode/utf8"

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
}

// WorkloadIdentityJournal is implemented by the controller's protected durable
// journal. Load returns a snapshot, or nil for an unused key. CompareAndSwap
// compares by value, atomically persists the change, and reports success only
// after durability is confirmed. A nil previous record means absent. A nil
// next record releases an attempt that the reserving call never dispatched.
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
	Journal     WorkloadIdentityJournal
	Audit       WorkloadIdentityCreateAudit
	ReadWitness ReadCreateWitness
}

// ReadCreateWitness reads the admitted candidate UID for exactly this preparation.
type ReadCreateWitness func(context.Context, PreparedWorkloadCreate) (UID, error)

type WorkloadIdentityProvisioner struct {
	native      *ProfileIdentityReader
	journal     WorkloadIdentityJournal
	audit       WorkloadIdentityCreateAudit
	readWitness ReadCreateWitness
}

func NewWorkloadIdentityProvisioner(cfg WorkloadIdentityProvisionerConfig) (*WorkloadIdentityProvisioner, error) {
	if !jwsv1.ValidID(cfg.ClusterID) || cfg.Journal == nil || !cfg.Audit.valid() {
		return nil, ErrInvalidConfig
	}
	native, err := NewProfileIdentityReader(cfg.ProfileIdentityConfig)
	if err != nil {
		return nil, err
	}
	return &WorkloadIdentityProvisioner{native: native, journal: cfg.Journal, audit: cfg.Audit, readWitness: cfg.ReadWitness}, nil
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
func (p *WorkloadIdentityProvisioner) Ensure(ctx context.Context, query WorkloadIdentityQuery,
	authorize func(context.Context) error,
) (ProfileIdentityQuery, error) {
	if p == nil || p.native == nil || ctx == nil || authorize == nil {
		return ProfileIdentityQuery{}, ErrInvalidConfig
	}
	if !dnsLabel.MatchString(query.AccountID) || !jwsv1.ValidApplicationID(query.ApplicationID) {
		return ProfileIdentityQuery{}, ErrInvalidProfileIdentityQuery
	}
	if scope := query.CreateScope; scope != (PreparedWorkloadCreateScope{}) &&
		(!scope.valid() || scope.Address.AccountID != query.AccountID || scope.Address.ApplicationID != query.ApplicationID) {
		return ProfileIdentityQuery{}, ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, p.native.timeout)
	defer cancel()
	if err := authorize(ctx); err != nil {
		return ProfileIdentityQuery{}, err
	}
	credential, err := readCredential(ctx, p.native.credentials)
	if err != nil {
		return ProfileIdentityQuery{}, err
	}
	key := WorkloadIdentityKey{ClusterID: p.native.clusterID, AccountID: query.AccountID}
	namespace := workloadIdentityResource{key: key, kind: "Namespace", resource: "namespaces",
		name: query.AccountID, collection: "/api/v1/namespaces"}
	nsRecord, err := p.ensureResource(ctx, credential, namespace, query.CreateScope, authorize)
	if err != nil {
		return ProfileIdentityQuery{}, err
	}

	key.ApplicationID = query.ApplicationID
	account := workloadIdentityResource{key: key, kind: "ServiceAccount", resource: "serviceaccounts",
		name: query.ApplicationID, namespace: query.AccountID, parentUID: nsRecord.UID,
		collection: namespace.objectPath() + "/serviceaccounts"}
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
	return ProfileIdentityQuery{ClusterID: key.ClusterID, AccountID: key.AccountID, ApplicationID: key.ApplicationID,
		NamespaceUID: nsRecord.UID, ServiceAccountUID: saRecord.UID}, nil
}

type workloadIdentityResource struct {
	key                             WorkloadIdentityKey
	kind, resource, name, namespace string
	collection                      string
	parentUID                       UID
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
		return p.readRecorded(ctx, credential, resource, binding, *current)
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

	attempt, err := newWorkloadIdentityRecord(binding)
	if err != nil {
		return WorkloadIdentityRecord{}, err
	}
	req, body, err := p.createRequest(ctx, credential, resource, attempt)
	if err != nil {
		return WorkloadIdentityRecord{}, err
	}
	won, err := p.journal.CompareAndSwapWorkloadIdentity(ctx, resource.key, nil, &attempt)
	if err != nil || !won {
		return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
	}
	err = authorize(ctx)
	if err == nil && ctx.Err() == nil && scope != (PreparedWorkloadCreateScope{}) {
		key := PreparedWorkloadCreateKey{ClusterID: resource.key.ClusterID, Kind: resource.kind,
			Namespace: resource.namespace, Name: resource.name, Marker: attempt.Marker}
		prepared, prepareErr := prepareWorkloadCreate(ctx, key, scope, resource.parentUID, "", attempt.AuditID, credential, body)
		err = prepareErr
		if err == nil {
			armed := attempt
			armed.Prepared = prepared
			won, err := p.journal.CompareAndSwapWorkloadIdentity(ctx, resource.key, &attempt, &armed)
			if err != nil || !won {
				return WorkloadIdentityRecord{}, ErrWorkloadIdentityUnconfirmed
			}
			attempt = armed
			req.Header.Set("User-Agent", nativecreate.FieldManager)
		}
		if err == nil {
			err = authorize(ctx)
		}
	}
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
