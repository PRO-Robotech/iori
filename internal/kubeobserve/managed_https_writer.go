// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// ManagedHTTPSCreateAttempt is the exact admitted native CREATE. The installed
// admission owner checks the authenticated scoped writer, namespace and
// Deployment UIDs, assignment and body before allowing the attempt.
type ManagedHTTPSCreateAttempt struct {
	InstallationID, ClusterID, AccountID, ProjectID, ApplicationID, EnvironmentID, ComponentID string
	NamespaceUID, DeploymentUID                                                                string
	AuditID, APIVersion, Kind, Resource, Namespace, Name, BodySHA256                           string
	Revision                                                                                   ManagedHTTPSRevision
	DispatchBefore                                                                             time.Time
	Auditless                                                                                  bool `json:"auditless,omitempty"`
}

// ManagedHTTPSWriterConfig uses an installation credential scoped to exact
// route objects. The creation guard installs a fail-closed admission witness
// for the native POST. An expired attempt can be released only after admission
// permanently excludes it and the exact object is confirmed absent.
type ManagedHTTPSWriterConfig struct {
	Kubernetes  RouteReferenceReaderConfig
	ClusterID   string
	Receipts    *ManagedHTTPSReceipts
	BeginCreate func(context.Context, ManagedHTTPSCreateAttempt) (finish func(), err error)
	BeginUpdate func(context.Context, ManagedHTTPSUpdateAttempt) (finish func(), err error)
	Audit       WorkloadIdentityCreateAudit
	// ReadCreateCandidate reads the private durable admission record. It is
	// required when Audit is unset and is never used in place of configured audit.
	ReadCreateCandidate   func(context.Context, ManagedHTTPSCreateAttempt) (UID, error)
	CloseUnadmittedCreate func(context.Context, ManagedHTTPSCreateAttempt) error
}

type ManagedHTTPSWriter struct {
	config ManagedHTTPSWriterConfig
	reader *ManagedHTTPSObserver
}

func NewManagedHTTPSWriter(config ManagedHTTPSWriterConfig) (*ManagedHTTPSWriter, error) {
	kube := config.Kubernetes
	if !jwsv1.ValidID(config.ClusterID) || config.Receipts == nil || config.BeginCreate == nil || !config.Audit.valid() ||
		(config.Audit.Read == nil && config.ReadCreateCandidate == nil) {
		return nil, ErrInvalidConfig
	}
	origin, client, err := newPinnedKubernetesClient(kube.Origin, kube.RootCAs, kube.Credentials, kube.Timeout)
	if err != nil {
		return nil, err
	}
	// Retain the API deadline for every exchange, including the response body.
	client.Timeout = kube.Timeout
	return &ManagedHTTPSWriter{config: config, reader: &ManagedHTTPSObserver{
		origin: origin, api: client, credentials: kube.Credentials, timeout: kube.Timeout,
	}}, nil
}

func (w *ManagedHTTPSWriter) Close() error {
	if w != nil {
		return w.reader.Close()
	}
	return nil
}

// Provision binds this writer to the active assignment and the independently
// recorded route-scoped OpenBao Issuer. Pass the returned callback to
// ManagedHTTPSObserver.Reconcile, which supplies a live assignment check.
func (w *ManagedHTTPSWriter) Provision(version ManagedHTTPSRevision, issuerUID string) ManagedHTTPSProvision {
	return func(ctx context.Context, plan *ManagedHTTPSRoute, checkCurrent func(context.Context) error) (ManagedHTTPSUIDs, error) {
		return w.ensure(ctx, plan, version, issuerUID, checkCurrent)
	}
}

type managedHTTPSWrite struct {
	writer       *ManagedHTTPSWriter
	plan         *ManagedHTTPSRoute
	receipt      *managedHTTPSReceipt
	token        string
	checkCurrent func(context.Context) error
}

func (w *ManagedHTTPSWriter) ensure(ctx context.Context, p *ManagedHTTPSRoute, version ManagedHTTPSRevision, issuerUID string,
	checkCurrent func(context.Context) error,
) (ManagedHTTPSUIDs, error) {
	if !w.valid(p, version, checkCurrent) || !routeReferenceUID(issuerUID) {
		return ManagedHTTPSUIDs{}, ErrInvalidConfig
	}
	// Each resource requires fresh authorization. Bound the six-resource
	// transaction independently of its single-request and dispatch deadlines.
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	release, err := w.config.Receipts.lock(p.name)
	if err != nil {
		return ManagedHTTPSUIDs{}, err
	}
	defer release()
	token, err := readCredential(ctx, w.reader.credentials)
	if err != nil {
		return ManagedHTTPSUIDs{}, err
	}
	binding, digest, err := w.reader.receiptDigests(p)
	if err != nil {
		return ManagedHTTPSUIDs{}, err
	}
	receipt, err := w.config.Receipts.load(p.name)
	if err != nil {
		return ManagedHTTPSUIDs{}, err
	}
	if err := checkCurrent(ctx); err != nil {
		return ManagedHTTPSUIDs{}, err
	}
	issuer, err := w.reader.read(ctx, token, p.issuer(issuerUID))
	if err != nil {
		return ManagedHTTPSUIDs{}, err
	}
	if err := p.verifyIssuer(issuer); err != nil {
		return ManagedHTTPSUIDs{}, err
	}
	if receipt == nil || (receipt.Retired && version.advances(receipt.Version)) {
		receipt = &managedHTTPSReceipt{Schema: 2, Address: p.target.Address, Binding: binding, Version: version, ManifestHash: digest,
			IssuerUID: issuerUID, Resources: map[string]managedHTTPSClaim{}}
		if err := w.config.Receipts.save(p.name, receipt); err != nil {
			return ManagedHTTPSUIDs{}, err
		}
	} else if receipt.Retiring || !receipt.matchesRoute(p.target.Address, binding) || receipt.IssuerUID != issuerUID ||
		(receipt.Version == version && receipt.ManifestHash != digest) ||
		(receipt.Version != version && !version.advances(receipt.Version)) {
		return ManagedHTTPSUIDs{}, fmt.Errorf("%w: assignment or route version", ErrManagedHTTPSMismatch)
	} else if receipt.Version != version || receipt.Schema == 1 {
		receipt.Schema, receipt.Address = 2, p.target.Address
		receipt.Version, receipt.ManifestHash = version, digest
		if err := w.config.Receipts.save(p.name, receipt); err != nil {
			return ManagedHTTPSUIDs{}, err
		}
	}
	state := managedHTTPSWrite{writer: w, plan: p, receipt: receipt, checkCurrent: checkCurrent}
	for _, object := range p.objects {
		if err := state.ensureOne(ctx, object); err != nil {
			return ManagedHTTPSUIDs{}, err
		}
	}
	if err := checkCurrent(ctx); err != nil {
		return ManagedHTTPSUIDs{}, err
	}
	return ManagedHTTPSUIDs{
		NetworkPolicy: receipt.Resources["NetworkPolicy"].UID, Service: receipt.Resources["Service"].UID,
		Certificate: receipt.Resources["Certificate"].UID, EnvoyProxy: receipt.Resources["EnvoyProxy"].UID,
		Gateway: receipt.Resources["Gateway"].UID, HTTPRoute: receipt.Resources["HTTPRoute"].UID, Issuer: issuerUID,
		httpRouteCreateID: receipt.Resources["HTTPRoute"].HTTPRouteCreateID,
	}, nil
}

func (w *ManagedHTTPSWriter) valid(p *ManagedHTTPSRoute, version ManagedHTTPSRevision, check func(context.Context) error) bool {
	return w != nil && p != nil && len(p.objects) != 0 && w.config.ClusterID == p.profile.ClusterID && version.valid() && check != nil
}

func (o *ManagedHTTPSObserver) receiptDigests(p *ManagedHTTPSRoute) (binding, desired string, err error) {
	envelope, err := json.Marshal([]any{o.origin.String(), p.name, p.hostname, p.profile, p.target.Deployment, p.target.ServiceAccountUID})
	if err != nil {
		return "", "", ErrInvalidConfig
	}
	manifests, err := p.Manifests()
	if err != nil {
		return "", "", err
	}
	intent, err := json.Marshal([]any{manifests, p.target.ProbePath})
	if err != nil {
		return "", "", ErrInvalidConfig
	}
	return managedHTTPSSHA256(envelope), managedHTTPSSHA256(intent), nil
}

func managedHTTPSSHA256(raw []byte) string {
	digest := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(digest[:])
}

// Bind the writer token and the admission lease to the very same context.
// Reopen projected credentials between resources so that a rotation cannot
// alter an armed request or stall the unstarted remainder of the plan.
func (s managedHTTPSWrite) ensureOne(ctx context.Context, object managedHTTPSObject) error {
	dispatch, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	token, err := readCredential(dispatch, s.writer.reader.credentials)
	if err != nil {
		return err
	}
	s.token = token
	return s.ensure(dispatch, object)
}

func (s managedHTTPSWrite) ensure(ctx context.Context, object managedHTTPSObject) error {
	ref := object.resource
	desired, err := json.Marshal(object.spec)
	if err != nil {
		return ErrInvalidConfig
	}
	claim, exists := s.receipt.Resources[ref.kind]
	if !exists {
		if _, err := s.writer.reader.read(ctx, s.token, managedHTTPSIdentity{resource: ref}); !errors.Is(err, errManagedHTTPSMissing) {
			if err != nil {
				return err
			}
			return fmt.Errorf("%w: existing %s has no creation receipt", ErrManagedHTTPSMismatch, ref.kind)
		}
		return s.create(ctx, ref, desired)
	}
	if claim.UID == "" {
		claim, err = s.recoverCreate(ctx, ref, claim)
		if err != nil {
			return err
		}
	}
	live, err := s.readOwned(ctx, ref, claim.UID)
	if err != nil {
		return err
	}
	claim, err = s.confirmPending(ref, claim, live)
	if err != nil {
		return err
	}
	if managedHTTPSWriterSpecEqual(ref.kind, live.spec, desired) {
		return nil
	}
	switch ref.kind {
	case "Service", "NetworkPolicy", "HTTPRoute":
		return s.patch(ctx, ref, claim, live, desired)
	default:
		return fmt.Errorf("%w: immutable %s spec changed", ErrManagedHTTPSMismatch, ref.kind)
	}
}

func (s managedHTTPSWrite) create(ctx context.Context, ref routeReferenceResource, desired json.RawMessage) error {
	id, err := uuid.NewRandom()
	if err != nil {
		return ErrManagedHTTPSReceipt
	}
	deadline, bounded := ctx.Deadline()
	if !bounded {
		return ErrInvalidConfig
	}
	claim := managedHTTPSClaim{AuditID: id.String(), CreateVersion: s.receipt.Version,
		CreateBefore: deadline.UTC(), Pending: desired, Auditless: s.writer.config.Audit.Read == nil}
	attempt, body, err := s.createRequest(ref, claim)
	if err != nil {
		return err
	}
	if err := s.saveClaim(ref.kind, claim); err != nil {
		return err
	}
	if err := s.checkCurrent(ctx); err != nil {
		return errors.Join(err, s.forgetUnsent(ref.kind))
	}
	finish, err := s.writer.config.BeginCreate(ctx, attempt)
	if err != nil || finish == nil {
		return errors.Join(ErrManagedHTTPSPending, err, s.forgetUnsent(ref.kind))
	}
	defer finish()
	if err := s.checkCurrent(ctx); err != nil {
		return errors.Join(err, s.forgetUnsent(ref.kind))
	}
	if !time.Now().Before(attempt.DispatchBefore) {
		return errors.Join(ErrManagedHTTPSPending, s.forgetUnsent(ref.kind))
	}
	raw, err := s.mutate(ctx, http.MethodPost, managedHTTPSCollection(ref), "application/json", body, &attempt, http.StatusCreated)
	if err != nil {
		return err
	}
	doc, err := decodeManagedHTTPSResource(raw, managedHTTPSIdentity{resource: ref})
	if err != nil || !s.owns(ref.kind, doc) || !managedHTTPSWriterSpecEqual(ref.kind, doc.spec, claim.Pending) {
		return fmt.Errorf("%w: admitted %s differs from its requested resource", ErrManagedHTTPSMismatch, ref.kind)
	}
	if attempt.Auditless && s.admittedCandidateUID(ctx, attempt) != doc.stamp.uid {
		return fmt.Errorf("%w: %s CREATE response lacks a matching admission record", ErrManagedHTTPSPending, ref.kind)
	}
	_, err = s.finishCreate(ctx, ref, claim, attempt, doc.stamp.uid)
	return err
}

func (s managedHTTPSWrite) recoverCreate(ctx context.Context, ref routeReferenceResource, claim managedHTTPSClaim) (managedHTTPSClaim, error) {
	attempt, body, err := s.createRequest(ref, claim)
	if err != nil {
		return managedHTTPSClaim{}, err
	}
	if attempt.Auditless != (s.writer.config.Audit.Read == nil) {
		return managedHTTPSClaim{}, fmt.Errorf("%w: %s CREATE requires its original audit configuration", ErrManagedHTTPSPending, ref.kind)
	}
	var uid string
	if attempt.Auditless {
		uid = s.admittedCandidateUID(ctx, attempt)
	} else {
		uid = s.auditUID(ctx, ref, attempt, body, claim.Pending)
	}
	if uid != "" {
		return s.finishCreate(ctx, ref, claim, attempt, uid)
	}
	closeAttempt := s.writer.config.CloseUnadmittedCreate
	if closeAttempt != nil && !time.Now().Before(attempt.DispatchBefore) && s.checkCurrent(ctx) == nil && closeAttempt(ctx, attempt) == nil {
		if _, err := s.writer.reader.read(ctx, s.token, managedHTTPSIdentity{resource: ref}); errors.Is(err, errManagedHTTPSMissing) {
			if err := s.forgetUnsent(ref.kind); err != nil {
				return managedHTTPSClaim{}, err
			}
		}
	}
	return managedHTTPSClaim{}, fmt.Errorf("%w: %s CREATE has no confirmed result", ErrManagedHTTPSPending, ref.kind)
}

func (s managedHTTPSWrite) admittedCandidateUID(ctx context.Context, attempt ManagedHTTPSCreateAttempt) string {
	uid, err := s.writer.config.ReadCreateCandidate(ctx, attempt)
	if err != nil || ctx.Err() != nil || !jwsv1.ValidJTI(string(uid)) || string(uid) == attempt.NamespaceUID || string(uid) == attempt.DeploymentUID {
		return ""
	}
	return string(uid)
}

func (s managedHTTPSWrite) finishCreate(ctx context.Context, ref routeReferenceResource, claim managedHTTPSClaim,
	attempt ManagedHTTPSCreateAttempt, uid string,
) (managedHTTPSClaim, error) {
	live, err := s.readOwned(ctx, ref, uid)
	if err != nil {
		return managedHTTPSClaim{}, err
	}
	if !managedHTTPSWriterSpecEqual(ref.kind, live.spec, claim.Pending) {
		return managedHTTPSClaim{}, fmt.Errorf("%w: %s CREATE readback", ErrManagedHTTPSMismatch, ref.kind)
	}
	if attempt.Auditless && !attempt.matchesStoredCreateManager(live.managedFields) {
		return managedHTTPSClaim{}, fmt.Errorf("%w: %s CREATE field manager readback", ErrManagedHTTPSMismatch, ref.kind)
	}
	accepted := managedHTTPSClaim{UID: uid, Applied: claim.Pending}
	if ref.kind == "HTTPRoute" {
		accepted.HTTPRouteCreateID = attempt.AuditID
	}
	return accepted, s.saveClaim(ref.kind, accepted)
}

func (s managedHTTPSWrite) confirmPending(ref routeReferenceResource, claim managedHTTPSClaim,
	live managedHTTPSDocument,
) (managedHTTPSClaim, error) {
	if len(claim.Updates) != 0 && live.stamp.revision != claim.UpdateVersion {
		match := slices.IndexFunc(claim.Updates, func(spec json.RawMessage) bool {
			return managedHTTPSWriterSpecEqual(ref.kind, live.spec, spec)
		})
		if match >= 0 {
			claim.Applied = claim.Updates[match]
		} else if !managedHTTPSWriterSpecEqual(ref.kind, live.spec, claim.Applied) {
			return managedHTTPSClaim{}, fmt.Errorf("%w: %s changed outside the confirmed update", ErrManagedHTTPSMismatch, ref.kind)
		}
		// Every delayed update tests the previous version. One current read
		// can confirm its result or prove that it can no longer commit.
		claim.Updates, claim.UpdateVersion = nil, ""
		return claim, s.saveClaim(ref.kind, claim)
	}
	if !managedHTTPSWriterSpecEqual(ref.kind, live.spec, claim.Applied) {
		return managedHTTPSClaim{}, fmt.Errorf("%w: %s changed outside the confirmed update", ErrManagedHTTPSMismatch, ref.kind)
	}
	return claim, nil
}

func (s managedHTTPSWrite) patch(ctx context.Context, ref routeReferenceResource, claim managedHTTPSClaim,
	live managedHTTPSDocument, desired json.RawMessage,
) error {
	if s.writer.config.BeginUpdate == nil {
		return ErrManagedHTTPSPending
	}
	attempt, body, err := s.prepareUpdate(ctx, ref, claim, live)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(claim.Updates, func(previous json.RawMessage) bool { return bytes.Equal(previous, desired) }) {
		if len(claim.Updates) == 8 {
			return fmt.Errorf("%w: unresolved %s updates", ErrManagedHTTPSPending, ref.kind)
		}
		claim.Updates = append(claim.Updates, desired)
	}
	claim.UpdateVersion = live.stamp.revision
	if err := s.saveClaim(ref.kind, claim); err != nil {
		return err
	}
	if err := s.checkCurrent(ctx); err != nil {
		return err
	}
	finish, err := s.writer.config.BeginUpdate(ctx, attempt)
	if err != nil || finish == nil {
		return errors.Join(ErrManagedHTTPSPending, err)
	}
	defer finish()
	if err := s.checkCurrent(ctx); err != nil {
		return err
	}
	if _, err := s.mutate(ctx, http.MethodPatch, ref.path(), "application/json-patch+json", body, nil, http.StatusOK); err != nil {
		return err
	}
	actual, err := s.readOwned(ctx, ref, claim.UID)
	if err != nil {
		return err
	}
	if !managedHTTPSWriterSpecEqual(ref.kind, actual.spec, desired) {
		return fmt.Errorf("%w: %s PATCH readback", ErrManagedHTTPSPending, ref.kind)
	}
	_, err = s.confirmPending(ref, claim, actual)
	return err
}

func (s managedHTTPSWrite) readOwned(ctx context.Context, ref routeReferenceResource, uid string) (managedHTTPSDocument, error) {
	doc, err := s.writer.reader.read(ctx, s.token, managedHTTPSIdentity{resource: ref, uid: uid})
	if err != nil {
		return managedHTTPSDocument{}, err
	}
	if !s.owns(ref.kind, doc) {
		return managedHTTPSDocument{}, fmt.Errorf("%w: %s ownership", ErrManagedHTTPSMismatch, ref.kind)
	}
	return doc, nil
}

func (s managedHTTPSWrite) owns(kind string, doc managedHTTPSDocument) bool {
	claim := s.receipt.Resources[kind]
	createID := claim.HTTPRouteCreateID
	if claim.UID == "" {
		createID = claim.AuditID
	}
	return s.plan.owns(kind, doc, createID)
}

func (s managedHTTPSWrite) saveClaim(kind string, claim managedHTTPSClaim) error {
	s.receipt.Resources[kind] = claim
	return s.writer.config.Receipts.save(s.plan.name, s.receipt)
}

func (s managedHTTPSWrite) forgetUnsent(kind string) error {
	delete(s.receipt.Resources, kind)
	return s.writer.config.Receipts.save(s.plan.name, s.receipt)
}

func managedHTTPSCollection(ref routeReferenceResource) string {
	return strings.TrimSuffix(ref.path(), "/"+ref.name)
}

func (s managedHTTPSWrite) createRequest(ref routeReferenceResource, claim managedHTTPSClaim) (ManagedHTTPSCreateAttempt, []byte, error) {
	p := s.plan
	body, err := p.manifest(ref, claim.Pending, claim.AuditID)
	if err != nil {
		return ManagedHTTPSCreateAttempt{}, nil, ErrInvalidConfig
	}
	canonical, err := canonicalManagedHTTPSJSON(body)
	if err != nil {
		return ManagedHTTPSCreateAttempt{}, nil, ErrInvalidConfig
	}
	return ManagedHTTPSCreateAttempt{
		InstallationID: p.profile.InstallationID, ClusterID: p.profile.ClusterID, AccountID: p.target.Address.AccountID,
		ProjectID: p.target.Address.ProjectID, ApplicationID: p.target.Address.ApplicationID, EnvironmentID: p.target.Address.EnvironmentID,
		ComponentID: p.target.ComponentID, NamespaceUID: p.target.Deployment.NamespaceUID, DeploymentUID: p.target.Deployment.UID,
		AuditID: claim.AuditID, APIVersion: ref.version, Kind: ref.kind, Resource: ref.plural, Namespace: ref.namespace, Name: ref.name,
		BodySHA256: managedHTTPSSHA256(canonical), Revision: claim.CreateVersion, DispatchBefore: claim.CreateBefore, Auditless: claim.Auditless,
	}, canonical, nil
}

func (s managedHTTPSWrite) mutate(ctx context.Context, method, path, contentType string, raw []byte, attempt *ManagedHTTPSCreateAttempt,
	successCodes ...int,
) ([]byte, error) {
	endpoint := s.writer.reader.origin
	endpoint.Path = path
	if method == http.MethodPatch {
		endpoint.RawQuery = url.Values{"fieldManager": {ManagedHTTPSUpdateFieldManager}, "fieldValidation": {"Strict"}}.Encode()
	} else if attempt != nil && attempt.Auditless {
		endpoint.RawQuery = url.Values{"fieldManager": {attempt.CreateFieldManager()}}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(raw))
	if err != nil {
		return nil, ErrInvalidConfig
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Cache-Control", "no-cache, no-store")
	if attempt != nil {
		req.Header.Set("Audit-ID", attempt.AuditID)
	}
	resp, err := s.writer.reader.api.Do(req)
	if err != nil {
		return nil, ErrManagedHTTPSPending
	}
	defer resp.Body.Close()
	accepted := false
	for _, code := range successCodes {
		accepted = accepted || resp.StatusCode == code
	}
	if !accepted || !kubernetesJSONContent(resp) || resp.ContentLength > maxRouteReferenceBytes {
		return nil, fmt.Errorf("%w: Kubernetes %s returned %d", ErrManagedHTTPSPending, method, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRouteReferenceBytes+1))
	if err != nil || len(body) > maxRouteReferenceBytes || ctx.Err() != nil {
		return nil, ErrManagedHTTPSPending
	}
	return body, nil
}

func canonicalManagedHTTPSJSON(raw []byte) ([]byte, error) { return jcs.Transform(raw) }
