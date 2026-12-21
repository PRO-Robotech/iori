// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"unicode/utf8"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/podshape"
)

var (
	ErrInvalidPodProvenanceQuery = errors.New("invalid expected Kubernetes Pod provenance")
	ErrPodProvenanceMismatch     = fmt.Errorf("%w: Kubernetes Pod or workload identity mismatch", ErrUnavailable)
	ErrPodShapeMismatch          = fmt.Errorf("%w: persisted Pod template mismatch", ErrUnavailable)
	podShapeDigest               = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// PodProvenanceConfig pins the Kubernetes API, namespace identity and workload
// labels for point reads. The credential needs GET access to the pinned
// Namespace and to the relevant Pods and ServiceAccounts in that namespace.
// Deployment enables independent checks of the live controller chain.
type PodProvenanceConfig struct {
	Config
	NamespaceUID UID
	Deployment   *DeploymentProvenancePin
}

// PodProvenanceQuery carries the exact Pod UID and direct controller reference
// from the caller's trusted observation, plus the provisioned ServiceAccount's
// name and UID. ResourceVersion can be supplied when the caller already knows
// the persisted Pod version it needs to observe.
type PodProvenanceQuery struct {
	Name               string
	UID                UID
	ResourceVersion    ResourceVersion
	ServiceAccountName string
	ServiceAccountUID  UID
	Owner              OwnerReference
	FinalCreateDigest  string // Optional fingerprint from the same UID's final validating CREATE.
}

// PodProvenance contains a persisted Pod projection, its stored controller
// reference and the namespace and ServiceAccount identities at the point read.
// Deployment is populated when the reader verified the pinned owner chain.
type PodProvenance struct {
	Pod               Pod
	NamespaceUID      UID
	ServiceAccountUID UID
	Controller        OwnerReference
	TemplateDigest    string // Populated when FinalCreateDigest matched the persisted Pod.
	Deployment        DeploymentProvenance
}

type PodProvenanceReader struct {
	namespacedReader
	deployment *DeploymentProvenancePin
}

type podReadCheck struct {
	controller  func(Pod) (OwnerReference, bool)
	terminalJob bool
}

func NewPodProvenanceReader(cfg PodProvenanceConfig) (*PodProvenanceReader, error) {
	var deployment *DeploymentProvenancePin
	if cfg.Deployment != nil {
		pin := *cfg.Deployment
		if !pin.valid() {
			return nil, ErrInvalidConfig
		}
		deployment = &pin
	}
	scope, err := newNamespacedReader(cfg.Config, cfg.NamespaceUID)
	if err != nil {
		return nil, err
	}
	return &PodProvenanceReader{namespacedReader: scope, deployment: deployment}, nil
}

// CloseIdleConnections releases the transport of a request-local reader.
func (r *PodProvenanceReader) CloseIdleConnections() {
	r.http.CloseIdleConnections()
}

// Get brackets Most Recent reads with exact Namespace and ServiceAccount
// identity checks under one credential and deadline. When a Deployment is
// pinned, the reader also verifies both live controller links and rechecks
// the object versions. Otherwise the returned controller is Pod metadata.
func (r *PodProvenanceReader) Get(ctx context.Context, query PodProvenanceQuery) (PodProvenance, error) {
	return r.get(ctx, query, nil)
}

// VerifyPersistedDeploymentPod verifies a known CREATE shape and the
// independently approved launch against the same live Deployment-owned Pod.
// The caller authenticates the CREATE evidence before supplying its identity.
func (r *PodProvenanceReader) VerifyPersistedDeploymentPod(ctx context.Context, query PodProvenanceQuery,
	verify func(json.RawMessage) error,
) (PodProvenance, error) {
	if r == nil || r.deployment == nil {
		return PodProvenance{}, ErrInvalidConfig
	}
	if query.FinalCreateDigest == "" || verify == nil {
		return PodProvenance{}, ErrInvalidPodProvenanceQuery
	}
	return r.get(ctx, query, verify)
}

// SameCollection verifies that UID-specific reads and the complete inventory
// use the same installed Kube API and exact namespace/label selector.
func (r *PodProvenanceReader) SameCollection(list *Reader) bool {
	if r == nil || r.http == nil || !list.Matches(r.namespace, r.matchLabels) || list.http == nil ||
		list.endpoint.Host != r.origin.Host || list.endpoint.Scheme != r.origin.Scheme {
		return false
	}
	podTransport, ok := r.http.Transport.(*http.Transport)
	listTransport, listOK := list.http.Transport.(*http.Transport)
	return ok && listOK && podTransport.TLSClientConfig != nil && listTransport.TLSClientConfig != nil &&
		podTransport.TLSClientConfig.RootCAs.Equal(listTransport.TLSClientConfig.RootCAs)
}

// CheckNode binds a Pod's node name to the current Node UID at this reader's
// pinned Kubernetes API. The node reader's credential needs GET on this Node.
func (r *PodProvenanceReader) CheckNode(ctx context.Context, name string, uid UID) error {
	if r == nil || r.http == nil || !dnsSubdomain(name) || !visibleASCII(string(uid), 512) {
		return ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return err
	}
	node, err := r.readCoreIdentity(ctx, credential, "/api/v1/nodes/"+name, "Node")
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return unavailable(ctx)
	}
	if node.name != name || node.uid != uid || node.namespace != "" || node.deletionTimestamp != nil {
		return ErrPodProvenanceMismatch
	}
	return nil
}

func (r *PodProvenanceReader) get(ctx context.Context, query PodProvenanceQuery, verify func(json.RawMessage) error) (PodProvenance, error) {
	if r == nil || r.http == nil {
		return PodProvenance{}, ErrInvalidConfig
	}
	if !r.accepts(query) {
		return PodProvenance{}, ErrInvalidPodProvenanceQuery
	}
	return r.readProvenance(ctx, query, verify, nil)
}

func (r *PodProvenanceReader) readProvenance(ctx context.Context, query PodProvenanceQuery, verify func(json.RawMessage) error, check *podReadCheck) (PodProvenance, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return PodProvenance{}, err
	}
	if err := r.verifyProvenanceScope(ctx, credential, query, false); err != nil {
		return PodProvenance{}, err
	}

	var observation PodProvenance
	if r.deployment == nil {
		observation, err = r.readPod(ctx, credential, query, verify, check)
	} else {
		observation, err = r.readDeploymentPod(ctx, credential, query, verify)
	}
	if ctx.Err() != nil {
		return PodProvenance{}, unavailable(ctx)
	}
	// Finish the identity bracket before returning a parent-only version conflict.
	if err != nil && err != errParentResourceVersionChanged {
		return PodProvenance{}, err
	}
	if err := r.verifyProvenanceScope(ctx, credential, query, true); err != nil {
		return PodProvenance{}, err
	}
	if ctx.Err() != nil {
		return PodProvenance{}, unavailable(ctx)
	}
	return observation, err
}

func (r *PodProvenanceReader) verifyProvenanceScope(ctx context.Context, credential string, query PodProvenanceQuery, closing bool) error {
	namespace := func(ctx context.Context) error { return r.verifyNamespace(ctx, credential) }
	account := func(ctx context.Context) error {
		return r.verifyServiceAccount(ctx, credential, query.ServiceAccountName, query.ServiceAccountUID)
	}
	if r.deployment != nil {
		checks, checking := errgroup.WithContext(ctx)
		checks.Go(func() error { return namespace(checking) })
		checks.Go(func() error { return account(checking) })
		return checks.Wait()
	}
	if closing {
		if err := account(ctx); err != nil {
			return err
		}
		return namespace(ctx)
	}
	if err := namespace(ctx); err != nil {
		return err
	}
	return account(ctx)
}

func (r *PodProvenanceReader) readPod(ctx context.Context, credential string, query PodProvenanceQuery, verify func(json.RawMessage) error, check *podReadCheck) (PodProvenance, error) {
	raw, err := r.readJSON(ctx, credential, r.coreNamespacePath()+"/pods/"+query.Name)
	if err != nil {
		return PodProvenance{}, err
	}
	var pod podJSON
	if !utf8.Valid(raw) || pod.decode(raw, true) != nil {
		return PodProvenance{}, ErrInvalidResponse
	}
	if pod.Name != query.Name || pod.Namespace != r.namespace || pod.UID != query.UID ||
		(query.ResourceVersion != "" && pod.ResourceVersion != query.ResourceVersion) ||
		pod.DeletionTimestamp != nil || pod.ServiceAccountName != query.ServiceAccountName ||
		!matchesLabels(pod.labels, r.matchLabels) {
		return PodProvenance{}, ErrPodProvenanceMismatch
	}
	owner := query.Owner
	if check == nil {
		if !slices.Contains(pod.OwnerReferences, owner) {
			return PodProvenance{}, ErrPodProvenanceMismatch
		}
	} else {
		var ok bool
		owner, ok = check.controller(pod.Pod)
		if !ok {
			return PodProvenance{}, ErrPodProvenanceMismatch
		}
	}
	if query.FinalCreateDigest != "" {
		if err := verifyPodShape(raw, query.FinalCreateDigest, check); err != nil {
			return PodProvenance{}, err
		}
	}
	if verify != nil && verify(raw) != nil {
		return PodProvenance{}, ErrPodShapeMismatch
	}

	return PodProvenance{
		Pod: pod.Pod, NamespaceUID: r.namespaceUID, ServiceAccountUID: query.ServiceAccountUID,
		Controller: owner, TemplateDigest: query.FinalCreateDigest,
	}, nil
}

func verifyPodShape(raw []byte, approved string, check *podReadCheck) error {
	var matched bool
	var err error
	if check != nil && check.terminalJob {
		matched, err = podshape.MatchTerminalJobCreate(raw, approved)
	} else {
		var digest string
		digest, err = podshape.Persisted(raw)
		matched = digest == approved
	}
	if err != nil {
		return ErrInvalidResponse
	}
	if !matched {
		return ErrPodShapeMismatch
	}
	return nil
}

// ValidCreateWitness checks an exact live read pinned by a final CREATE
// observation. The controller selects the current persisted resource version.
func (q PodProvenanceQuery) ValidCreateWitness() bool {
	return q.ResourceVersion == "" && q.FinalCreateDigest != "" && q.valid()
}

func (q PodProvenanceQuery) valid() bool {
	owner := q.Owner
	knownController := (owner.Kind == "ReplicaSet" && owner.APIVersion == "apps/v1") ||
		(owner.Kind == "Job" && owner.APIVersion == "batch/v1")
	return q.validIdentity() && knownController && owner.Controller && dnsSubdomain(owner.Name) && visibleASCII(string(owner.UID), 512)
}

func (q PodProvenanceQuery) validIdentity() bool {
	return dnsSubdomain(q.Name) && visibleASCII(string(q.UID), 512) &&
		(q.ResourceVersion == "" || validVersion(q.ResourceVersion)) &&
		dnsSubdomain(q.ServiceAccountName) && visibleASCII(string(q.ServiceAccountUID), 512) &&
		(q.FinalCreateDigest == "" || podShapeDigest.MatchString(q.FinalCreateDigest))
}

func (r *PodProvenanceReader) accepts(query PodProvenanceQuery) bool {
	return query.valid() && (r.deployment == nil || r.deployment.accepts(query))
}

func (r *PodProvenanceReader) verifyNamespace(ctx context.Context, credential string) error {
	namespace, err := r.readNamespace(ctx, credential)
	if errors.Is(err, errNamespaceIdentityMismatch) || namespace.deletionTimestamp != nil {
		return ErrPodProvenanceMismatch
	}
	return err
}

func (r *PodProvenanceReader) verifyServiceAccount(ctx context.Context, credential, name string, uid UID) error {
	account, err := r.readCoreIdentity(ctx, credential, r.coreNamespacePath()+"/serviceaccounts/"+name, "ServiceAccount")
	if err != nil {
		return err
	}
	if account.name != name || account.namespace != r.namespace || account.uid != uid || account.deletionTimestamp != nil {
		return ErrPodProvenanceMismatch
	}
	return nil
}
