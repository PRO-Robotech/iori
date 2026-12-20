// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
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
	cnpgMaterialGrantSlots      = "0123456789abcdef"
	cnpgMaterialGrantPrefix     = "iori-cnpg-material-slot-"
	cnpgMaterialGrantNamespace  = "prt-cnpg"
	cnpgMaterialGrantOrder      = "iori.pro-robotech.io/cnpg-order"
	cnpgMaterialGrantPurpose    = "iori.pro-robotech.io/cnpg-purpose"
	cnpgMaterialGrantLease      = "iori.pro-robotech.io/cnpg-lease"
	cnpgMaterialGrantExpires    = "iori.pro-robotech.io/cnpg-expires-at"
)

// cnpgMaterialGrants controls the fixed Role and RoleBinding names reserved
// for the audit capture process. Only its reconcile loops mutate these slots.
type cnpgMaterialGrants struct {
	origin       string
	client       *http.Client
	credentials  func(context.Context) (string, error)
	namespaceUID string
	confirm      func(context.Context, cnpgMaterialGrantIntent, dbordereffect.WriterIdentity) (time.Time, error)
	slots        [len(cnpgMaterialGrantSlots)]chan *cnpgMaterialGrantAttempt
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

func newCNPGMaterialGrants(peer *cnpgKindAuditPeer,
	confirm func(context.Context, cnpgMaterialGrantIntent, dbordereffect.WriterIdentity) (time.Time, error),
) *cnpgMaterialGrants {
	manager := &cnpgMaterialGrants{origin: peer.epoch.APIServer.Origin, credentials: effectTokenFile(cnpgKindAuditKube+"token", true),
		namespaceUID: peer.epoch.Namespace.NamespaceUID, client: peer.client, confirm: confirm}
	for i := range manager.slots {
		manager.slots[i] = make(chan *cnpgMaterialGrantAttempt)
	}
	return manager
}

func cnpgMaterialGrantObjects(purpose, cluster string, owner cnpgMaterialGrantOwner, nonce string, expires time.Time) (
	cnpgMaterialGrantObject, cnpgMaterialGrantObject, error,
) {
	var empty cnpgMaterialGrantObject
	slot, err := cnpgMaterialGrantSlot(cluster)
	if err != nil || !jwsv1.ValidJTI(owner.UID) || owner.APIVersion != "v1" || owner.Kind != "Pod" || owner.Name == "" ||
		owner.Controller != nil || owner.BlockOwnerDeletion != nil || !jwsv1.ValidJTI(nonce) || expires.IsZero() {
		return empty, empty, dborderowner.ErrDenied
	}
	namespace := cnpgMaterialGrantNamespace
	rule := func(group, resource, name string) cnpgMaterialGrantRule {
		return cnpgMaterialGrantRule{Groups: []string{group}, Resources: []string{resource}, Names: []string{name}, Verbs: []string{"get"}}
	}
	var rules []cnpgMaterialGrantRule
	switch purpose {
	case cnpgMaterialTLSGrant:
		rules = []cnpgMaterialGrantRule{rule("", "secrets", cluster+"-server-tls")}
	case cnpgMaterialReplicaGrant:
		rules = []cnpgMaterialGrantRule{rule("", "secrets", cluster+"-replication-tls")}
	case cnpgMaterialBrokerGrant:
		rules = []cnpgMaterialGrantRule{rule("", "secrets", cluster+"-migration-broker-tls")}
	case cnpgMaterialBindingGrant, cnpgMaterialMigrationGrant:
		secret := cluster + "-runtime-password"
		if purpose == cnpgMaterialMigrationGrant {
			secret = cluster + "-migration-broker-tls"
		}
		rules = []cnpgMaterialGrantRule{
			rule("postgresql.cnpg.io", "clusters", cluster),
			rule("postgresql.cnpg.io", "databases", cluster+"-application"),
			rule("postgresql.cnpg.io", "databaseroles", cluster+"-runtime"),
			rule("", "secrets", secret),
		}
	default:
		return empty, empty, dborderowner.ErrDenied
	}
	name := cnpgMaterialGrantPrefix + string(cnpgMaterialGrantSlots[slot])
	meta := cnpgMaterialGrantMeta{Name: name, Namespace: namespace, Labels: map[string]string{"app.kubernetes.io/managed-by": cnpgMaterialGrantSA},
		Annotations: map[string]string{cnpgMaterialGrantOrder: cluster, cnpgMaterialGrantPurpose: purpose,
			cnpgMaterialGrantLease: nonce, cnpgMaterialGrantExpires: expires.UTC().Format(time.RFC3339Nano)},
		OwnerReferences: []cnpgMaterialGrantOwner{owner}}
	role := cnpgMaterialGrantObject{APIVersion: cnpgMaterialGrantAPIVersion, Kind: "Role", Metadata: meta, Rules: rules}
	binding := cnpgMaterialGrantObject{APIVersion: cnpgMaterialGrantAPIVersion, Kind: "RoleBinding", Metadata: meta,
		RoleRef:  &cnpgMaterialGrantRef{APIGroup: cnpgMaterialGrantRBAC, Kind: "Role", Name: name},
		Subjects: []cnpgMaterialGrantSubject{{Kind: "ServiceAccount", Namespace: namespace, Name: cnpgMaterialGrantSA}}}
	return role, binding, nil
}

func cnpgMaterialGrantSlot(cluster string) (int, error) {
	suffix := strings.TrimSuffix(strings.TrimPrefix(cluster, "iori-"), "-pg")
	if len(suffix) != 24 || "iori-"+suffix+"-pg" != cluster || strings.ToLower(suffix) != suffix {
		return 0, dborderowner.ErrDenied
	}
	if _, err := hex.DecodeString(suffix); err != nil {
		return 0, dborderowner.ErrDenied
	}
	return strings.IndexByte(cnpgMaterialGrantSlots, suffix[0]), nil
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

func (m *cnpgMaterialGrants) authenticate(ctx context.Context) (string, dbordereffect.WriterIdentity, cnpgMaterialGrantOwner, error) {
	var identity dbordereffect.WriterIdentity
	var owner cnpgMaterialGrantOwner
	token, err := m.credentials(ctx)
	if err != nil || len(token) > 16<<10 || ctx.Err() != nil {
		return "", identity, owner, dborderowner.ErrUnavailable
	}
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	if err != nil || actor.Username != dbordereffect.CNPGQualificationActorUsername || !jwsv1.ValidJTI(actor.UID) ||
		actor.Namespace != "prt-cnpg" || actor.ServiceAccount != cnpgMaterialGrantSA ||
		actor.PodName == "" || !jwsv1.ValidJTI(actor.PodUID) {
		return "", identity, owner, dborderowner.ErrDenied
	}
	raw, code, err := m.exchange(ctx, token, http.MethodPost, "/apis/authentication.k8s.io/v1/selfsubjectreviews",
		[]byte(`{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`))
	if err != nil || code != http.StatusCreated {
		return "", identity, owner, dborderowner.ErrUnavailable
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
		return "", identity, owner, dborderowner.ErrDenied
	}
	userInfo := review.Status.UserInfo
	podName, podUID := userInfo.Extra["authentication.kubernetes.io/pod-name"], userInfo.Extra["authentication.kubernetes.io/pod-uid"]
	if userInfo.Username != actor.Username || userInfo.UID != actor.UID ||
		len(podName) != 1 || podName[0] != actor.PodName || len(podUID) != 1 || podUID[0] != actor.PodUID {
		return "", identity, owner, dborderowner.ErrDenied
	}
	return token, dbordereffect.WriterIdentity{Username: actor.Username, UID: actor.UID}, cnpgMaterialGrantOwner{APIVersion: "v1", Kind: "Pod", Name: actor.PodName, UID: actor.PodUID}, nil
}

// create resolves an uncertain apply-PATCH by reading the very same nonce, Pod UID
// and rules. A previous or foreign generation of this slot cannot satisfy it.
func (m *cnpgMaterialGrants) create(ctx context.Context, token, collection string, expected cnpgMaterialGrantObject) error {
	body, err := json.Marshal(expected)
	deadline, bounded := ctx.Deadline()
	if err != nil || !bounded || ctx.Err() != nil || !time.Now().Before(deadline) {
		return dborderowner.ErrUnavailable
	}
	query := url.Values{"fieldManager": {cnpgMaterialGrantGuardName}, "fieldValidation": {"Strict"}, "timeout": {time.Until(deadline).String()}}
	_, _, _ = m.exchange(ctx, token, http.MethodPatch, collection+"/"+expected.Metadata.Name+"?"+query.Encode(), body)
	observed, err := m.readSlotObject(ctx, token, collection, expected.Metadata.Name)
	if err != nil || observed == nil || !reflect.DeepEqual(observed.object, expected) {
		return dborderowner.ErrUnavailable
	}
	return nil
}

type cnpgMaterialObservedGrant struct {
	object cnpgMaterialGrantObject
	uid    string
	rv     string
}

func (m *cnpgMaterialGrants) readSlotObject(ctx context.Context, token, collection, name string) (*cnpgMaterialObservedGrant, error) {
	raw, code, err := m.exchange(ctx, token, http.MethodGet, collection+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	if code == http.StatusNotFound {
		return nil, nil
	}
	var object cnpgMaterialGrantObject
	var record struct {
		Metadata struct{ CreationTimestamp time.Time }
	}
	if code != http.StatusOK || json.Unmarshal(raw, &object) != nil || json.Unmarshal(raw, &record) != nil ||
		!jwsv1.ValidJTI(object.Metadata.UID) || !jwsv1.ValidID(object.Metadata.ResourceVersion) ||
		object.Metadata.ResourceVersion == "0" || object.Metadata.Deletion != nil || len(object.Metadata.OwnerReferences) != 1 {
		return nil, dborderowner.ErrUnavailable
	}
	meta := object.Metadata
	annotations := meta.Annotations
	expires, err := time.Parse(time.RFC3339Nano, annotations[cnpgMaterialGrantExpires])
	created := record.Metadata.CreationTimestamp
	if err != nil || created.IsZero() || !expires.After(created) || expires.After(created.Add(cnpgMaterialGrantLifetime+time.Second)) ||
		annotations[cnpgMaterialGrantExpires] != expires.UTC().Format(time.RFC3339Nano) {
		return nil, dborderowner.ErrDenied
	}
	role, binding, err := cnpgMaterialGrantObjects(annotations[cnpgMaterialGrantPurpose], annotations[cnpgMaterialGrantOrder],
		meta.OwnerReferences[0], annotations[cnpgMaterialGrantLease], expires)
	if err != nil {
		return nil, err
	}
	want := role
	if collection == cnpgMaterialGrantCollection("rolebindings", cnpgMaterialGrantNamespace) {
		want = binding
	}
	object.Metadata.UID, object.Metadata.ResourceVersion = "", ""
	if want.Metadata.Name != name || !reflect.DeepEqual(object, want) {
		return nil, dborderowner.ErrDenied
	}
	return &cnpgMaterialObservedGrant{object: object, uid: meta.UID, rv: meta.ResourceVersion}, nil
}

func (m *cnpgMaterialGrants) deleteObserved(ctx context.Context, token, collection string, observed *cnpgMaterialObservedGrant) error {
	if observed == nil {
		return nil
	}
	preconditions, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": map[string]string{
		"uid": observed.uid, "resourceVersion": observed.rv,
	}})
	if err != nil {
		return dborderowner.ErrInvalid
	}
	name := observed.object.Metadata.Name
	_, _, _ = m.exchange(ctx, token, http.MethodDelete, collection+"/"+name, preconditions)
	if live, err := m.readSlotObject(ctx, token, collection, name); err != nil || live != nil {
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
		media := "application/json"
		if method == http.MethodPatch {
			media = "application/apply-patch+yaml"
		}
		request.Header.Set("Content-Type", media)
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
