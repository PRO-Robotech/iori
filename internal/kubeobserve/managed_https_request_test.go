//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
)

type requestFixture struct {
	*managedHTTPSFixture
	object, metadata, annotations, owner, cert, status httpsFixtureObject
	admission                                          ManagedHTTPSCertificateRequest
	change                                             func(*managedHTTPSReceipt)
	after                                              func(*managedHTTPSReceipt)
	skip, revoke, busy                                 bool
}

func newRequestFixture(t *testing.T, revision int64, approval bool) *requestFixture {
	t.Helper()
	f := newManagedHTTPSFixture(t)
	p := f.route
	name := p.certificateRequest(revision).resource.name
	key := p.certificateName() + "-z46xj"
	ann := httpsFixtureObject{"cert-manager.io/certificate-name": p.certificateName(),
		"cert-manager.io/certificate-revision": strconv.FormatInt(revision, 10), "cert-manager.io/private-key-secret-name": key}
	owner := httpsFixtureObject{"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "name": p.certificateName(),
		"uid": f.uids.Certificate, "controller": true, "blockOwnerDeletion": true}
	meta := httpsFixtureObject{"namespace": p.target.Address.AccountID, "name": name, "uid": routeReferenceTestUID(18),
		"generation": 1, "annotations": ann, "ownerReferences": []httpsFixtureObject{owner}}
	req := f.kube[p.certificateRequest(1).resource.path()]
	obj := httpsFixtureObject{"metadata": meta, "apiVersion": "cert-manager.io/v1", "kind": "CertificateRequest", "spec": req["spec"]}
	admission := ManagedHTTPSCertificateRequest{Namespace: p.target.Address.AccountID, Name: name, Approval: approval}
	if approval {
		meta["resourceVersion"] = "156"
		admission.OldObject = marshalManagedHTTPSCSRSpec(t, obj)
		obj["status"] = httpsFixtureObject{"conditions": []httpsFixtureObject{httpsCondition("Approved", "cert-manager.io")}}
	}
	cert := f.routeObject("Certificate")
	state := httpsFixtureObject{"nextPrivateKeySecretName": key, "conditions": []httpsFixtureObject{httpsCondition("Issuing", "Issuing")}}
	if revision > 1 {
		// Ready still describes the previous certificate at renewal.
		state["revision"] = revision - 1
		state["conditions"] = []httpsFixtureObject{httpsCondition("Ready", "Ready"), httpsCondition("Issuing", "Renewing")}
	}
	cert["status"] = state
	return &requestFixture{managedHTTPSFixture: f, object: obj, metadata: meta, annotations: ann, owner: owner, cert: cert, status: state, admission: admission}
}

func (f *requestFixture) check(t *testing.T) error {
	t.Helper()
	_, err := f.run(t, func(o *ManagedHTTPSObserver) (ManagedHTTPSObservation, error) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		receipts, err := OpenManagedHTTPSReceipts(dir)
		if err != nil {
			t.Fatal(err)
		}
		binding, digest, err := o.receiptDigests(f.route)
		if err != nil {
			t.Fatal(err)
		}
		version := ManagedHTTPSRevision{Generation: 20, Revision: 32, TargetsDigest: "sha256:" + strings.Repeat("d", 64)}
		receipt := &managedHTTPSReceipt{Schema: 2, Address: f.route.target.Address, Version: version, Binding: binding, ManifestHash: digest,
			IssuerUID: f.uids.Issuer, Resources: map[string]managedHTTPSClaim{}}
		for _, item := range f.route.objects {
			if item.resource.kind == "Certificate" {
				receipt.Resources["Certificate"] = managedHTTPSClaim{UID: f.uids.Certificate, Applied: marshalManagedHTTPSCSRSpec(t, item.spec)}
			}
		}
		persist := func(change func(*managedHTTPSReceipt)) {
			unlock, err := receipts.lock(f.route.name)
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			if change != nil {
				change(receipt)
			}
			if err := receipts.save(f.route.name, receipt); err != nil {
				t.Fatal(err)
			}
		}
		persist(f.change)
		if f.busy {
			release, err := receipts.lock(f.route.name)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
		}
		verifier := func(_ context.Context, a RouteReferenceAddress, v ManagedHTTPSRevision, issuerUID string, inspect func(*ManagedHTTPSRoute) error) error {
			if f.skip {
				return nil
			}
			if a != f.route.target.Address || v != version || issuerUID != f.uids.Issuer {
				return ErrManagedHTTPSMismatch
			}
			if err := inspect(f.route); err != nil {
				return err
			}
			if f.after != nil {
				persist(f.after)
			}
			if f.revoke {
				return ErrManagedHTTPSPending
			}
			return nil
		}
		f.admission.Object = marshalManagedHTTPSCSRSpec(t, f.object)
		return ManagedHTTPSObservation{}, o.CheckCertificateRequest(t.Context(), receipts, f.admission, verifier)
	})
	return err
}

func TestManagedHTTPSRequestForIssueRenewAndRetry(t *testing.T) {
	for _, step := range []struct {
		name     string
		revision int64
		approval bool
	}{
		{"first issue", 1, false}, {"first approval", 1, true}, {"renew", 7, false}, {"renewal approval", 7, true},
	} {
		t.Run(step.name, func(t *testing.T) {
			f := newRequestFixture(t, step.revision, step.approval)
			if err := f.check(t); err != nil {
				t.Fatal(err)
			}
			if !step.approval {
				f.metadata["uid"] = routeReferenceTestUID(19)
				if err := f.check(t); err != nil {
					t.Fatalf("retry with new request UID: %v", err)
				}
			}
		})
	}
}

func TestManagedHTTPSRequestRejectsStaleOrUnownedIssuance(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*requestFixture)
	}{
		{"different issuer", func(f *requestFixture) {
			f.object["spec"].(httpsFixtureObject)["issuerRef"] = managedHTTPSIssuerRef{Name: "other"}
		}},
		{"different signer", func(f *requestFixture) { f.object["spec"].(httpsFixtureObject)["uid"] = routeReferenceTestUID(40) }},
		{"missing CSR", func(f *requestFixture) { delete(f.object["spec"].(httpsFixtureObject), "request") }},
		{"another namespace", func(f *requestFixture) { f.admission.Namespace = "acc00000000000000001" }},
		{"different parent", func(f *requestFixture) { f.owner["uid"] = routeReferenceTestUID(23) }},
		{"parent is not controller", func(f *requestFixture) { f.owner["controller"] = false }},
		{"multiple parents", func(f *requestFixture) { f.metadata["ownerReferences"] = []httpsFixtureObject{f.owner, f.owner} }},
		{"request terminating", func(f *requestFixture) { f.metadata["deletionTimestamp"] = "2026-01-01T00:00:00Z" }},
		{"alternate request name", func(f *requestFixture) { f.admission.Name += "-extra"; f.metadata["name"] = f.admission.Name }},
		{"unrelated key Secret", func(f *requestFixture) { f.annotations["cert-manager.io/private-key-secret-name"] = "other" }},
		{"old revision", func(f *requestFixture) { f.status["revision"] = 7 }},
		{"noncanonical revision", func(f *requestFixture) { f.annotations["cert-manager.io/certificate-revision"] = "07" }},
		{"missing private key reference", func(f *requestFixture) { delete(f.status, "nextPrivateKeySecretName") }},
		{"stale issuing condition", func(f *requestFixture) { f.cert["metadata"].(httpsFixtureObject)["generation"] = 2 }},
		{"previous ready only", func(f *requestFixture) {
			f.status["conditions"] = []httpsFixtureObject{httpsCondition("Ready", "Ready")}
		}},
		{"changed requested names", func(f *requestFixture) { f.cert["spec"].(httpsFixtureObject)["dnsNames"] = []string{"foreign.example"} }},
		{"recreated certificate", func(f *requestFixture) { f.cert["metadata"].(httpsFixtureObject)["uid"] = routeReferenceTestUID(27) }},
		{"recreated issuer", func(f *requestFixture) {
			f.kube[f.route.issuer("").resource.path()]["metadata"].(httpsFixtureObject)["uid"] = routeReferenceTestUID(24)
		}},
		{"recreated application SA", func(f *requestFixture) {
			for _, o := range f.kube {
				if o["kind"] == "ServiceAccount" {
					o["metadata"].(httpsFixtureObject)["uid"] = routeReferenceTestUID(33)
				}
			}
		}},
		{"SA changed during admission", func(f *requestFixture) {
			for path, o := range f.kube {
				if o["kind"] == "ServiceAccount" {
					f.changedPath = path
				}
			}
		}},
		{"retiring", func(f *requestFixture) { f.change = func(r *managedHTTPSReceipt) { r.Retiring = true } }},
		{"missing certificate receipt", func(f *requestFixture) {
			f.change = func(r *managedHTTPSReceipt) { delete(r.Resources, "Certificate") }
		}},
		{"wrong journal", func(f *requestFixture) {
			f.change = func(r *managedHTTPSReceipt) { r.Binding = "sha256:" + strings.Repeat("1", 64) }
		}},
		{"concurrent reconciliation", func(f *requestFixture) { f.busy = true }},
		{"retired between checks", func(f *requestFixture) { f.after = func(r *managedHTTPSReceipt) { r.Retiring = true } }},
		{"new assignment between checks", func(f *requestFixture) { f.after = func(r *managedHTTPSReceipt) { r.Version.Generation++ } }},
		{"resolver skipped inspection", func(f *requestFixture) { f.skip = true }},
		{"revoked before closing read", func(f *requestFixture) { f.revoke = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, approval := range []bool{false, true} {
				f := newRequestFixture(t, 7, approval)
				test.edit(f)
				if err := f.check(t); err == nil {
					t.Fatalf("request accepted, approval=%v", approval)
				}
			}
		})
	}
}

func TestManagedHTTPSRequestBindsApprovalToStoredObject(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*requestFixture)
	}{
		{"missing earlier request", func(f *requestFixture) { f.admission.OldObject = nil }},
		{"different UID", func(f *requestFixture) { f.metadata["uid"] = routeReferenceTestUID(22) }},
		{"changed spec", func(f *requestFixture) { f.object["spec"].(httpsFixtureObject)["groups"] = []string{"different"} }},
		{"different resource version", func(f *requestFixture) { f.metadata["resourceVersion"] = "157" }},
		{"already approved", func(f *requestFixture) { f.admission.OldObject = marshalManagedHTTPSCSRSpec(t, f.object) }},
		{"missing approval", func(f *requestFixture) { delete(f.object, "status") }},
		{"denied", func(f *requestFixture) {
			f.object["status"] = httpsFixtureObject{"conditions": []httpsFixtureObject{httpsCondition("Approved", "approved"), httpsCondition("Denied", "denied")}}
		}},
		{"issued", func(f *requestFixture) {
			f.object["status"].(httpsFixtureObject)["certificate"] = []byte("already issued")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRequestFixture(t, 2, true)
			test.edit(f)
			if err := f.check(t); !errors.Is(err, ErrManagedHTTPSMismatch) {
				t.Fatalf("approval validation: %v", err)
			}
		})
	}
}

func TestManagedHTTPSRequestDoesNotCreateMissingJournal(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	receipts, err := OpenManagedHTTPSReceipts(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receipts.requestReceipt("unknown", "other", routeReferenceTestUID(1)); err == nil {
		t.Fatal("accepted absent receipt")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatalf("unexpected admission side effects: %v %v", files, err)
	}
}
