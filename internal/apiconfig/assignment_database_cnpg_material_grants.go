// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	cnpgMaterialTLSGrant        = "tls-read"
	cnpgMaterialBindingGrant    = "material-read"
	cnpgMaterialReplicaGrant    = "replica-read"
	cnpgMaterialBrokerGrant     = "broker-read"
	cnpgMaterialMigrationGrant  = "migration-read"
	cnpgMaterialGrantRBAC       = "rbac.authorization.k8s.io"
	cnpgMaterialGrantAPIVersion = cnpgMaterialGrantRBAC + "/v1"
	cnpgMaterialGrantSA         = dbordereffect.CNPGQualificationActorName
	cnpgMaterialGrantLimit      = 16 << 10
)

// cnpgMaterialGrants opens temporary named GET access in the protected CNPG
// authority. The installation's admission policy must constrain its dynamic
// Role and RoleBinding privileges to this exact namespace, shape and actor.
type cnpgMaterialGrants struct {
	origin       string
	client       *http.Client
	credentials  func(context.Context) (string, error)
	reader       dbordereffect.WriterIdentity
	namespaceUID string
	migration    bool
	slots        [64]chan struct{}
}

type cnpgMaterialGrantRule struct {
	Groups    []string `json:"apiGroups"`
	Resources []string `json:"resources"`
	Names     []string `json:"resourceNames"`
	Verbs     []string `json:"verbs"`
}

type cnpgMaterialGrantOwner struct {
	APIVersion         string `json:"apiVersion"`
	Kind               string `json:"kind"`
	Name               string `json:"name"`
	UID                string `json:"uid"`
	Controller         *bool  `json:"controller,omitempty"`
	BlockOwnerDeletion *bool  `json:"blockOwnerDeletion,omitempty"`
}

type cnpgMaterialGrantMeta struct {
	Name            string                   `json:"name"`
	Namespace       string                   `json:"namespace"`
	UID             string                   `json:"uid,omitempty"`
	ResourceVersion string                   `json:"resourceVersion,omitempty"`
	Labels          map[string]string        `json:"labels"`
	Annotations     map[string]string        `json:"annotations"`
	OwnerReferences []cnpgMaterialGrantOwner `json:"ownerReferences"`
	Deletion        *time.Time               `json:"deletionTimestamp,omitempty"`
	Finalizers      []string                 `json:"finalizers,omitempty"`
}

type cnpgMaterialGrantRef struct {
	APIGroup string `json:"apiGroup"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
}

type cnpgMaterialGrantSubject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	APIGroup  string `json:"apiGroup,omitempty"`
}

type cnpgMaterialGrantObject struct {
	APIVersion string                     `json:"apiVersion"`
	Kind       string                     `json:"kind"`
	Metadata   cnpgMaterialGrantMeta      `json:"metadata"`
	Rules      []cnpgMaterialGrantRule    `json:"rules,omitempty"`
	RoleRef    *cnpgMaterialGrantRef      `json:"roleRef,omitempty"`
	Subjects   []cnpgMaterialGrantSubject `json:"subjects,omitempty"`
}

func newCNPGMaterialGrants(cnpg *AssignmentDatabaseCNPG, tokenFile string) (*cnpgMaterialGrants, error) {
	if cnpg == nil || !validMaterialPath(tokenFile) || !cnpg.file.Kubernetes.ManagedQualification {
		return nil, dborderowner.ErrInvalid
	}
	kube := cnpg.file.Kubernetes
	roots, err := LoadRoots(kube.CAFile)
	if err != nil {
		return nil, err
	}
	transport, err := dbordereffect.NewCNPGKubernetesTransport(kube.CAFile, roots, cnpg.serverPin)
	if err != nil {
		return nil, err
	}
	manager := &cnpgMaterialGrants{origin: kube.Origin, credentials: effectTokenFile(tokenFile, true), reader: cnpg.qualificationActor(),
		namespaceUID: kube.NamespaceUID, migration: cnpg.file.Migration != nil,
		client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	for i := range manager.slots {
		manager.slots[i] = make(chan struct{}, 1)
	}
	return manager, nil
}

// withOrder is called only after an independent scoped read confirms the
// accepted order and current assignment. The caller performs its protected
// reads before returning. Revocation checks the native UID and revision.
func (m *cnpgMaterialGrants) withOrder(ctx context.Context, order dborderowner.EffectOrder, ns dbordereffect.NamespaceTarget,
	purpose string, read func(context.Context) error,
) (err error) {
	if m == nil || ctx == nil || read == nil || ns.Namespace != "prt-cnpg" || ns.NamespaceUID != m.namespaceUID ||
		(!m.migration && purpose != cnpgMaterialTLSGrant && purpose != cnpgMaterialBindingGrant) {
		return dborderowner.ErrInvalid
	}
	target, err := dbordereffect.CNPGMaterialTargetForOrder(ns, order)
	if err != nil {
		return err
	}
	token, owner, err := m.authenticate(ctx)
	if err != nil {
		return err
	}
	role, binding, err := cnpgMaterialGrantObjects(ns.Namespace, purpose, target, owner)
	if err != nil {
		return err
	}
	slot := m.slots[int(sha256.Sum256([]byte(target.ClusterName))[0])%len(m.slots)]
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	case <-ctx.Done():
		return dborderowner.ErrUnavailable
	}
	if err := m.confirmGuard(ctx, token, ns, owner); err != nil {
		return err
	}
	collectRole := cnpgMaterialGrantCollection("roles", ns.Namespace)
	collectBinding := cnpgMaterialGrantCollection("rolebindings", ns.Namespace)
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if cleanupErr := m.revoke(cleanup, token, collectBinding, binding); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
			return
		}
		if cleanupErr := m.revoke(cleanup, token, collectRole, role); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
			return
		}
		err = errors.Join(err, m.waitAccess(cleanup, token, role, false))
	}()
	if err := m.revoke(ctx, token, collectBinding, binding); err != nil {
		return err
	}
	if err := m.waitAccess(ctx, token, role, false); err != nil {
		return err
	}
	if err := m.ensure(ctx, token, collectRole, role); err != nil {
		return err
	}
	if err := m.ensure(ctx, token, collectBinding, binding); err != nil {
		return err
	}
	if err := m.waitAccess(ctx, token, role, true); err != nil {
		return err
	}
	return read(ctx)
}

func cnpgMaterialGrantObjects(namespace, purpose string, target dbordereffect.CNPGMaterialTarget, owner cnpgMaterialGrantOwner) (
	cnpgMaterialGrantObject, cnpgMaterialGrantObject, error,
) {
	var empty cnpgMaterialGrantObject
	suffix := strings.TrimSuffix(strings.TrimPrefix(target.ClusterName, "iori-"), "-pg")
	decoded, err := hex.DecodeString(suffix)
	if err != nil || len(decoded) != 12 || "iori-"+suffix+"-pg" != target.ClusterName || strings.ToLower(suffix) != suffix ||
		namespace != "prt-cnpg" || !jwsv1.ValidJTI(owner.UID) || owner.APIVersion != "v1" || owner.Kind != "Pod" || owner.Name == "" ||
		owner.Controller != nil || owner.BlockOwnerDeletion != nil {
		return empty, empty, dborderowner.ErrDenied
	}
	rule := func(group, resource, name string) cnpgMaterialGrantRule {
		return cnpgMaterialGrantRule{Groups: []string{group}, Resources: []string{resource}, Names: []string{name}, Verbs: []string{"get"}}
	}
	var rules []cnpgMaterialGrantRule
	switch purpose {
	case cnpgMaterialTLSGrant:
		rules = []cnpgMaterialGrantRule{rule("", "secrets", target.ClusterName+"-server-tls")}
	case cnpgMaterialReplicaGrant:
		rules = []cnpgMaterialGrantRule{rule("", "secrets", target.ClusterName+"-replication-tls")}
	case cnpgMaterialBrokerGrant:
		rules = []cnpgMaterialGrantRule{rule("", "secrets", target.ClusterName+"-migration-broker-tls")}
	case cnpgMaterialBindingGrant, cnpgMaterialMigrationGrant:
		secret := target.RuntimeRoleName + "-password"
		if purpose == cnpgMaterialMigrationGrant {
			secret = target.ClusterName + "-migration-broker-tls"
		}
		rules = []cnpgMaterialGrantRule{
			rule("postgresql.cnpg.io", "clusters", target.ClusterName),
			rule("postgresql.cnpg.io", "databases", target.DatabaseName),
			rule("postgresql.cnpg.io", "databaseroles", target.RuntimeRoleName),
			rule("", "secrets", secret),
		}
	default:
		return empty, empty, dborderowner.ErrDenied
	}
	name := "iori-cnpg-" + purpose + "-" + suffix
	meta := cnpgMaterialGrantMeta{Name: name, Namespace: namespace, Labels: map[string]string{"app.kubernetes.io/managed-by": cnpgMaterialGrantSA},
		Annotations:     map[string]string{"iori.pro-robotech.io/cnpg-order": target.ClusterName},
		OwnerReferences: []cnpgMaterialGrantOwner{owner}}
	role := cnpgMaterialGrantObject{APIVersion: cnpgMaterialGrantAPIVersion, Kind: "Role", Metadata: meta, Rules: rules}
	binding := cnpgMaterialGrantObject{APIVersion: cnpgMaterialGrantAPIVersion, Kind: "RoleBinding", Metadata: meta,
		RoleRef:  &cnpgMaterialGrantRef{APIGroup: cnpgMaterialGrantRBAC, Kind: "Role", Name: name},
		Subjects: []cnpgMaterialGrantSubject{{Kind: "ServiceAccount", Namespace: namespace, Name: cnpgMaterialGrantSA}}}
	return role, binding, nil
}

func (m *cnpgMaterialGrants) waitAccess(ctx context.Context, token string, role cnpgMaterialGrantObject, want bool) error {
	// RBAC's informer can lag a successful RoleBinding mutation.
	for _, rule := range role.Rules {
		for {
			allowed, err := m.allowed(ctx, token, role.Metadata.Namespace, rule)
			if err != nil {
				return err
			}
			if allowed == want {
				break
			}
			timer := time.NewTimer(40 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return dborderowner.ErrUnavailable
			case <-timer.C:
			}
		}
	}
	return nil
}

func (m *cnpgMaterialGrants) allowed(ctx context.Context, token, namespace string, rule cnpgMaterialGrantRule) (bool, error) {
	body, err := json.Marshal(map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
		"spec": map[string]any{"resourceAttributes": map[string]string{"namespace": namespace, "verb": "get",
			"group": rule.Groups[0], "version": "v1", "resource": rule.Resources[0], "name": rule.Names[0]}}})
	if err != nil {
		return false, dborderowner.ErrInvalid
	}
	raw, code, err := m.exchange(ctx, token, http.MethodPost, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", body)
	var response struct {
		APIVersion, Kind string
		Status           struct {
			Allowed         *bool
			Denied          bool
			EvaluationError string
		}
	}
	if err != nil || code != http.StatusCreated || json.Unmarshal(raw, &response) != nil ||
		response.APIVersion != "authorization.k8s.io/v1" || response.Kind != "SelfSubjectAccessReview" ||
		response.Status.Allowed == nil || response.Status.EvaluationError != "" || *response.Status.Allowed && response.Status.Denied {
		return false, dborderowner.ErrUnavailable
	}
	return *response.Status.Allowed, nil
}

func cnpgMaterialGrantCollection(resource, namespace string) string {
	return "/apis/" + cnpgMaterialGrantAPIVersion + "/namespaces/" + namespace + "/" + resource
}

func (m *cnpgMaterialGrants) authenticate(ctx context.Context) (string, cnpgMaterialGrantOwner, error) {
	var owner cnpgMaterialGrantOwner
	token, err := m.credentials(ctx)
	if err != nil || len(token) > 16<<10 || ctx.Err() != nil {
		return "", owner, dborderowner.ErrUnavailable
	}
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	if err != nil || actor.Username != m.reader.Username || actor.UID != m.reader.UID ||
		actor.Namespace != "prt-cnpg" || actor.ServiceAccount != cnpgMaterialGrantSA ||
		actor.PodName == "" || !jwsv1.ValidJTI(actor.PodUID) {
		return "", owner, dborderowner.ErrDenied
	}
	raw, code, err := m.exchange(ctx, token, http.MethodPost, "/apis/authentication.k8s.io/v1/selfsubjectreviews",
		[]byte(`{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`))
	if err != nil || code != http.StatusCreated {
		return "", owner, dborderowner.ErrUnavailable
	}
	var review struct {
		APIVersion, Kind string
		Status           struct {
			UserInfo struct {
				Username, UID string
				Extra         map[string][]string
			}
		}
	}
	if json.Unmarshal(raw, &review) != nil || review.APIVersion != "authentication.k8s.io/v1" || review.Kind != "SelfSubjectReview" {
		return "", owner, dborderowner.ErrDenied
	}
	identity := review.Status.UserInfo
	podName, podUID := identity.Extra["authentication.kubernetes.io/pod-name"], identity.Extra["authentication.kubernetes.io/pod-uid"]
	if identity.Username != actor.Username || identity.UID != actor.UID ||
		len(podName) != 1 || podName[0] != actor.PodName || len(podUID) != 1 || podUID[0] != actor.PodUID {
		return "", owner, dborderowner.ErrDenied
	}
	return token, cnpgMaterialGrantOwner{APIVersion: "v1", Kind: "Pod", Name: actor.PodName, UID: actor.PodUID}, nil
}

func (m *cnpgMaterialGrants) ensure(ctx context.Context, token, collection string, expected cnpgMaterialGrantObject) error {
	if _, exists, err := m.read(ctx, token, collection, expected); err != nil || exists {
		return err
	}
	raw, err := json.Marshal(expected)
	if err != nil {
		return dborderowner.ErrInvalid
	}
	// An uncertain CREATE can have committed. Always read the named object
	// before granting access, and let the deferred readback revoke it.
	_, _, _ = m.exchange(ctx, token, http.MethodPost, collection+"?fieldValidation=Strict", raw)
	if _, exists, err := m.read(ctx, token, collection, expected); err != nil || !exists {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (m *cnpgMaterialGrants) read(ctx context.Context, token, collection string, expected cnpgMaterialGrantObject) (cnpgMaterialGrantMeta, bool, error) {
	var empty cnpgMaterialGrantMeta
	raw, code, err := m.exchange(ctx, token, http.MethodGet, collection+"/"+expected.Metadata.Name, nil)
	if err != nil {
		return empty, false, err
	}
	if code == http.StatusNotFound {
		return empty, false, nil
	}
	var got cnpgMaterialGrantObject
	if code != http.StatusOK || json.Unmarshal(raw, &got) != nil || !jwsv1.ValidJTI(got.Metadata.UID) ||
		!jwsv1.ValidID(got.Metadata.ResourceVersion) || got.Metadata.ResourceVersion == "0" || got.Metadata.Deletion != nil {
		return empty, false, dborderowner.ErrUnavailable
	}
	meta := got.Metadata
	got.Metadata.UID, got.Metadata.ResourceVersion = "", ""
	if !reflect.DeepEqual(got, expected) {
		return empty, false, dborderowner.ErrDenied
	}
	return meta, true, nil
}

func (m *cnpgMaterialGrants) revoke(ctx context.Context, token, collection string, expected cnpgMaterialGrantObject) error {
	meta, exists, err := m.read(ctx, token, collection, expected)
	if err != nil || !exists {
		return err
	}
	preconditions, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": map[string]string{
		"uid": meta.UID, "resourceVersion": meta.ResourceVersion,
	}})
	if err != nil {
		return dborderowner.ErrInvalid
	}
	_, _, _ = m.exchange(ctx, token, http.MethodDelete, collection+"/"+meta.Name, preconditions)
	if _, exists, err := m.read(ctx, token, collection, expected); err != nil || exists {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (m *cnpgMaterialGrants) exchange(ctx context.Context, token, method, path string, body []byte) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, method, m.origin+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, dborderowner.ErrInvalid
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Cache-Control", "no-store")
	if len(body) != 0 {
		request.Header.Set("Content-Type", "application/json")
		request.GetBody = nil
	}
	response, err := m.client.Do(request)
	if err != nil {
		return nil, 0, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > cnpgMaterialGrantLimit {
		return nil, 0, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, cnpgMaterialGrantLimit+1))
	if err != nil || ctx.Err() != nil || len(raw) > cnpgMaterialGrantLimit {
		return nil, 0, dborderowner.ErrUnavailable
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return nil, 0, dborderowner.ErrUnavailable
	}
	return canonical, response.StatusCode, nil
}
