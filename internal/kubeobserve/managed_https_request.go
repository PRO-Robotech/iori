// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gowebpki/jcs"
)

// ManagedHTTPSCertificateRequest is a CREATE or the first Approved=True
// transition of an existing cert-manager request. It contains no private key.
type ManagedHTTPSCertificateRequest struct {
	Namespace, Name   string
	Object, OldObject json.RawMessage
	Approval          bool
}

// ManagedHTTPSCertificateCheck derives a plan from the current assignment,
// inspects the native objects and confirms that the assignment is still live.
// The issuer must have been confirmed for this exact version by Iori API.
type ManagedHTTPSCertificateCheck func(context.Context, RouteReferenceAddress,
	ManagedHTTPSRevision, string, func(*ManagedHTTPSRoute) error) error

var managedRequestName = regexp.MustCompile(`^(iori-web-[0-9a-f]{32})-tls-([1-9][0-9]{0,18})$`)

type managedRequestObject struct {
	APIVersion, Kind string
	Metadata         struct {
		Namespace, Name, UID, ResourceVersion string
		Generation                            uint64
		DeletionTimestamp                     json.RawMessage
		Annotations                           map[string]string
		OwnerReferences                       []struct {
			managedHTTPSOwnerReference
			Controller, BlockOwnerDeletion bool
		}
	}
	Spec   json.RawMessage
	Status struct {
		Certificate, CA []byte
		Conditions      []routeReferenceCondition
	}
}

func (r *managedRequestObject) matches(req ManagedHTTPSCertificateRequest, approved bool) bool {
	m := r.Metadata
	if r.APIVersion != managedHTTPSCertVersion || r.Kind != "CertificateRequest" || len(r.Spec) == 0 ||
		m.Namespace != req.Namespace || m.Name != req.Name || !routeReferenceUID(m.UID) || m.Generation != 1 ||
		len(m.DeletionTimestamp) != 0 || len(m.OwnerReferences) != 1 || !m.OwnerReferences[0].Controller ||
		!m.OwnerReferences[0].BlockOwnerDeletion || len(r.Status.Certificate) != 0 || len(r.Status.CA) != 0 {
		return false
	}
	var sawApproval bool
	for _, c := range r.Status.Conditions {
		switch c.Type {
		case "Approved":
			if sawApproval || c.Status != "True" {
				return false
			}
			sawApproval = true
		case "Denied":
			return false
		case "Ready":
			if c.Status == "True" || c.Reason == "Failed" || c.Reason == "Issued" {
				return false
			}
		}
	}
	return sawApproval == approved
}

func (req ManagedHTTPSCertificateRequest) decode() (*managedRequestObject, error) {
	var current, previous managedRequestObject
	if json.Unmarshal(req.Object, &current) != nil || !current.matches(req, req.Approval) {
		return nil, ErrManagedHTTPSMismatch
	}
	if !req.Approval {
		if (len(req.OldObject) > 0 && string(req.OldObject) != "null") || current.Metadata.ResourceVersion != "" ||
			len(current.Status.Conditions) != 0 {
			return nil, ErrManagedHTTPSMismatch
		}
		return &current, nil
	}
	if json.Unmarshal(req.OldObject, &previous) != nil || !previous.matches(req, false) ||
		!validVersion(ResourceVersion(previous.Metadata.ResourceVersion)) ||
		previous.Metadata.ResourceVersion != current.Metadata.ResourceVersion || previous.Metadata.UID != current.Metadata.UID ||
		!maps.Equal(previous.Metadata.Annotations, current.Metadata.Annotations) ||
		!slices.Equal(previous.Metadata.OwnerReferences, current.Metadata.OwnerReferences) {
		return nil, ErrManagedHTTPSMismatch
	}
	before, err := jcs.Transform(previous.Spec)
	after, afterErr := jcs.Transform(current.Spec)
	if err != nil || afterErr != nil || !bytes.Equal(before, after) {
		return nil, ErrManagedHTTPSMismatch
	}
	return &current, nil
}

// CheckCertificateRequest authorizes both the initial issue and renewals.
// Only an established certificate claim can trigger an assignment lookup.
// A concurrent provisioning writer or retirement causes a retry. Never create
// a journal entry or wait on a lock from an admission handler.
func (o *ManagedHTTPSObserver) CheckCertificateRequest(parent context.Context, receipts *ManagedHTTPSReceipts,
	req ManagedHTTPSCertificateRequest, resolve ManagedHTTPSCertificateCheck,
) error {
	if o == nil || o.api == nil || parent == nil || receipts == nil || resolve == nil || parent.Err() != nil {
		return ErrInvalidConfig
	}
	parts := managedRequestName.FindStringSubmatch(req.Name)
	if parts == nil {
		return ErrManagedHTTPSMismatch
	}
	current, err := req.decode()
	if err != nil {
		return err
	}
	key := parts[1]
	ctx, cancel := context.WithTimeout(parent, o.timeout)
	defer cancel()
	start, err := receipts.requestReceipt(key, req.Namespace, current.Metadata.OwnerReferences[0].UID)
	if err != nil {
		return err
	}

	verified := false
	err = resolve(ctx, start.Address, start.Version, start.IssuerUID, func(plan *ManagedHTTPSRoute) error {
		if plan == nil || plan.name != key || plan.target.Address != start.Address || len(plan.objects) == 0 {
			return ErrManagedHTTPSMismatch
		}
		binding, desired, err := o.receiptDigests(plan)
		if err != nil || binding != start.Binding || desired != start.ManifestHash {
			return ErrManagedHTTPSMismatch
		}
		if _, err := plan.checkRequestProfile(current.Spec); err != nil {
			return err
		}
		if err := o.verifyIssuingCertificate(ctx, plan, current, start, parts[2]); err != nil {
			return err
		}
		verified = true
		return nil
	})
	if err != nil {
		return err
	}
	if !verified || ctx.Err() != nil {
		return ErrManagedHTTPSPending
	}
	closing, err := receipts.requestReceipt(key, req.Namespace, current.Metadata.OwnerReferences[0].UID)
	if err != nil || closing.Version != start.Version || closing.Address != start.Address || closing.Binding != start.Binding ||
		closing.ManifestHash != start.ManifestHash || closing.IssuerUID != start.IssuerUID {
		return ErrManagedHTTPSPending
	}
	return ctx.Err()
}

func (j *ManagedHTTPSReceipts) requestReceipt(key, namespace, certUID string) (*managedHTTPSReceipt, error) {
	release, err := j.lockRoute(key, false)
	if err != nil {
		return nil, err
	}
	defer release()
	r, err := j.load(key)
	if err != nil {
		return nil, err
	}
	if r == nil || r.Schema != 2 || r.Retiring || r.Address.AccountID != namespace || !routeReferenceUID(certUID) ||
		r.Resources["Certificate"].UID != certUID {
		return nil, ErrManagedHTTPSMismatch
	}
	if len(r.Resources["Certificate"].Updates) != 0 {
		return nil, ErrManagedHTTPSPending
	}
	return r, nil
}

func (o *ManagedHTTPSObserver) verifyIssuingCertificate(ctx context.Context, p *ManagedHTTPSRoute,
	req *managedRequestObject, r *managedHTTPSReceipt, revision string,
) error {
	owner := managedHTTPSOwnerReference{APIVersion: managedHTTPSCertVersion, Kind: "Certificate", Name: p.certificateName(), UID: r.Resources["Certificate"].UID}
	m := req.Metadata
	if m.OwnerReferences[0].managedHTTPSOwnerReference != owner || m.UID == owner.UID ||
		m.Annotations["cert-manager.io/certificate-name"] != owner.Name ||
		m.Annotations["cert-manager.io/certificate-revision"] != revision {
		return ErrManagedHTTPSMismatch
	}
	token, err := readCredential(ctx, o.credentials)
	if err != nil {
		return err
	}
	stamps, err := o.readWorkload(ctx, token, p)
	if err != nil {
		return err
	}
	issuerRef := p.issuer(r.IssuerUID)
	issuer, err := o.read(ctx, token, issuerRef)
	if err != nil {
		return err
	}
	if err := p.verifyIssuer(issuer); err != nil {
		return err
	}
	stamps[issuerRef.resource] = issuer.stamp
	var found bool
	for _, item := range p.objects {
		if item.resource.kind != "Certificate" {
			continue
		}
		cert, err := o.read(ctx, token, managedHTTPSIdentity{resource: item.resource, uid: owner.UID})
		if err != nil {
			return err
		}
		if !p.owns("Certificate", cert, "") || !managedHTTPSExactSpec("Certificate", cert.spec, item.spec) ||
			!managedHTTPSExactSpec("Certificate", r.Resources["Certificate"].Applied, item.spec) ||
			!matchesPendingIssuance(cert, revision, m.Annotations["cert-manager.io/private-key-secret-name"], owner.Name) {
			return ErrManagedHTTPSMismatch
		}
		found = true
		stamps[item.resource] = cert.stamp
	}
	if !found {
		return ErrManagedHTTPSMismatch
	}
	return o.confirmRouteStamps(ctx, token, stamps)
}

func matchesPendingIssuance(certificate managedHTTPSDocument, revision, keyName, certificateName string) bool {
	var status struct {
		Revision                 *int64
		NextPrivateKeySecretName string
		Conditions               []routeReferenceCondition
	}
	if certificate.stamp.generation == 0 || json.Unmarshal(certificate.status, &status) != nil ||
		!dnsSubdomain(keyName) || !strings.HasPrefix(keyName, certificateName+"-") || status.NextPrivateKeySecretName != keyName ||
		checkRouteConditions(status.Conditions, certificate.stamp.generation, routeConditionRequirement{kind: "Issuing", status: "True"}) != RouteReferenceConfirmed {
		return false
	}
	// status.revision counts successful issuances. Neither Deployment
	// generation nor the Certificate's Ready state indicates the next one.
	if status.Revision == nil {
		return revision == "1"
	}
	return *status.Revision > 0 && strconv.FormatInt(*status.Revision+1, 10) == revision
}
