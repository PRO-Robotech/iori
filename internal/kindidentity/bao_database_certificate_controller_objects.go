// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	databaseCertificateControllerCoreCollection = "/api/v1/namespaces/" + databaseDataCertificateNamespace
	databaseCertificateControllerCMCollection   = "/apis/" + databaseDataCertificateVersion + "/namespaces/" + databaseDataCertificateNamespace
	databaseCertificateControllerRBACGroup      = "rbac.authorization.k8s.io"
	databaseCertificateControllerRBACCollection = "/apis/" + databaseCertificateControllerRBACGroup + "/v1/namespaces/" + databaseDataCertificateNamespace
)

type databaseCertificateControllerObject struct {
	kind, name, collection string
	document               any
	publication            dborderowner.Publication
}

type databaseCertificateControllerObservation struct {
	name, uid, revision string
	raw                 json.RawMessage
}

func databaseCertificateControllerRoot(publication dborderowner.Publication, certificate BaoDatabaseDataCertificate) databaseCertificateControllerObject {
	return databaseCertificateControllerObject{kind: certificate.Kind, name: certificate.Metadata.Name,
		collection: databaseCertificateControllerCMCollection + "/certificates", document: certificate, publication: publication}
}

func databaseCertificateControllerChildren(certificate BaoDatabaseDataCertificate, plan BaoDatabaseDataPKIPlan,
	certificateUID string,
) [4]databaseCertificateControllerObject {
	owner := baoDatabaseDataCertificateOwnerReference{APIVersion: databaseDataCertificateVersion, Kind: "Certificate",
		Name: certificate.Metadata.Name, UID: certificateUID}
	issuer := plan.Issuer
	issuer.Metadata.OwnerReferences = []baoDatabaseDataCertificateOwnerReference{owner}
	serviceAccount := issuer.Spec.Vault.Auth.Kubernetes.ServiceAccountRef.Name
	metadata := BaoDatabaseDataCertificateMetadata{Name: serviceAccount, Namespace: databaseDataCertificateNamespace,
		OwnerReferences: []baoDatabaseDataCertificateOwnerReference{owner}, Annotations: certificate.Metadata.Annotations}
	const rbacVersion = databaseCertificateControllerRBACGroup + "/v1"
	return [4]databaseCertificateControllerObject{
		{kind: "ServiceAccount", name: serviceAccount, collection: databaseCertificateControllerCoreCollection + "/serviceaccounts",
			document: map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": metadata, "automountServiceAccountToken": false}},
		{kind: "Role", name: serviceAccount, collection: databaseCertificateControllerRBACCollection + "/roles",
			document: map[string]any{"apiVersion": rbacVersion, "kind": "Role", "metadata": metadata,
				"rules": []map[string][]string{{"apiGroups": {""}, "resources": {"serviceaccounts/token"}, "resourceNames": {serviceAccount}, "verbs": {"create"}}}}},
		{kind: "RoleBinding", name: serviceAccount, collection: databaseCertificateControllerRBACCollection + "/rolebindings",
			document: map[string]any{"apiVersion": rbacVersion, "kind": "RoleBinding", "metadata": metadata,
				"roleRef": map[string]string{"apiGroup": databaseCertificateControllerRBACGroup, "kind": "Role", "name": serviceAccount},
				"subjects": []map[string]string{{"kind": "ServiceAccount", "namespace": databaseCertificateRequesterNamespace,
					"name": databaseCertificateRequesterAccount}}}},
		{kind: "Issuer", name: issuer.Metadata.Name, collection: databaseCertificateControllerCMCollection + "/issuers", document: issuer},
	}
}

func verifyDatabaseCertificateRequester(ctx context.Context, kube kubernetesAPI, expectedUID string) error {
	return verifyDatabaseCertificateServiceAccount(ctx, kube, databaseCertificateRequesterNamespace, databaseCertificateRequesterAccount, expectedUID)
}

func verifyDatabaseCertificateServiceAccount(ctx context.Context, kube kubernetesAPI, namespace, name, expectedUID string) error {
	uid, err := readDatabasePhysicalServiceAccount(ctx, kube, namespace, name)
	if err != nil {
		return err
	}
	if uid != expectedUID {
		return errDatabaseDataCertificate
	}
	return nil
}

func readDatabasePhysicalServiceAccount(ctx context.Context, kube kubernetesAPI, namespace, name string) (string, error) {
	path := "/api/v1/namespaces/" + namespace + "/serviceaccounts/" + name
	var account struct {
		APIVersion string                             `json:"apiVersion"`
		Kind       string                             `json:"kind"`
		Metadata   BaoDatabaseDataCertificateMetadata `json:"metadata"`
	}
	var raw json.RawMessage
	if err := kube.get(ctx, path, &raw); err != nil {
		return "", err
	}
	if _, err := nativecreate.DecodeObject(raw); err != nil || json.Unmarshal(raw, &account) != nil {
		return "", errDatabaseDataCertificate
	}
	m := account.Metadata
	if account.APIVersion != "v1" || account.Kind != "ServiceAccount" || m.Namespace != namespace || m.Name != name ||
		!jwsv1.ValidJTI(m.UID) || m.ResourceVersion == "" || m.DeletionTimestamp != nil {
		return "", errDatabaseDataCertificate
	}
	return m.UID, ctx.Err()
}

func ensureDatabaseCertificateObject(ctx context.Context, kube kubernetesAPI, obj databaseCertificateControllerObject, create bool,
	check func(context.Context) (time.Time, error),
) (databaseCertificateControllerObservation, error) {
	var none databaseCertificateControllerObservation
	found, err := readDatabaseCertificateObject(ctx, kube, obj)
	if !errors.Is(err, errKubernetesNotFound) {
		return found, err
	}
	if !create {
		return none, ErrBaoDatabaseCertificatePending
	}
	body, err := json.Marshal(obj.document)
	if err != nil {
		return none, errDatabaseDataCertificate
	}
	until, err := check(ctx)
	if err != nil {
		return none, err
	}
	if err := checkDatabaseEnrollmentDeadline(ctx, until); err != nil {
		return none, err
	}
	dispatch, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	var created json.RawMessage
	writeErr := kube.request(dispatch, http.MethodPost, obj.collection, body, &created)
	var responseUID string
	if writeErr == nil {
		response, err := obj.observe(created)
		if err != nil {
			return none, err
		}
		responseUID = response.uid
	}
	// A competing controller or a lost response can only succeed when a
	// separate exact-name GET confirms the planned object and its owner.
	found, err = readDatabaseCertificateObject(ctx, kube, obj)
	if err != nil || (responseUID != "" && responseUID != found.uid) {
		return none, errors.Join(errDatabaseDataCertificate, writeErr, err)
	}
	return found, nil
}

func readDatabaseCertificateObject(ctx context.Context, kube kubernetesAPI,
	obj databaseCertificateControllerObject,
) (databaseCertificateControllerObservation, error) {
	var raw json.RawMessage
	if err := kube.get(ctx, obj.collection+"/"+obj.name, &raw); err != nil {
		return databaseCertificateControllerObservation{}, err
	}
	return obj.observe(raw)
}

func recheckDatabaseCertificateObservation(ctx context.Context, kube kubernetesAPI, obj databaseCertificateControllerObject,
	previous databaseCertificateControllerObservation,
) error {
	current, err := readDatabaseCertificateObject(ctx, kube, obj)
	return sameDatabaseCertificateObservation(previous, current, err)
}

func sameDatabaseCertificateObservation(previous, current databaseCertificateControllerObservation, err error) error {
	if err != nil || current.name != previous.name || current.uid != previous.uid {
		return errors.Join(errDatabaseDataCertificate, err)
	}
	if current.revision != previous.revision {
		return ErrBaoDatabaseCertificatePending
	}
	return nil
}

func (obj databaseCertificateControllerObject) observe(raw json.RawMessage) (databaseCertificateControllerObservation, error) {
	var none databaseCertificateControllerObservation
	drift := func() error {
		return fmt.Errorf("%w: Kubernetes %s %s differs from the plan", errDatabaseDataCertificate, obj.kind, obj.name)
	}
	found, err := nativecreate.DecodeObject(raw)
	uid, live := routeIssuerUID(found)
	m, _ := found["metadata"].(map[string]any)
	if err != nil || !live || !jwsv1.ValidJTI(uid) || found["kind"] != obj.kind || m["name"] != obj.name || m["namespace"] != databaseDataCertificateNamespace {
		return none, drift()
	}
	result := databaseCertificateControllerObservation{name: obj.name, uid: uid, revision: m["resourceVersion"].(string), raw: raw}
	switch obj.kind {
	case "Certificate":
		var certificate BaoDatabaseDataCertificate
		if json.Unmarshal(raw, &certificate) != nil || certificate.Metadata.Generation != 1 ||
			(certificate.Status != nil && certificate.Status.Revision < 0) ||
			ValidateBaoDatabaseDataCertificate(obj.publication, certificate) != nil {
			return none, drift()
		}
		return result, nil
	case "Issuer":
		if databaseTokenInteger(m["generation"]) != 1 {
			return none, drift()
		}
		delete(found, "status")
	case "ServiceAccount":
		for _, field := range []string{"imagePullSecrets", "secrets"} {
			if databaseDataEmptyArray(found[field]) {
				delete(found, field)
			}
		}
	}
	for _, field := range []string{"uid", "resourceVersion", "creationTimestamp", "deletionTimestamp", "generation", "managedFields"} {
		delete(m, field)
	}
	planned, err := json.Marshal(obj.document)
	if err != nil {
		return none, drift()
	}
	expected, err := nativecreate.DecodeObject(planned)
	if err != nil || !reflect.DeepEqual(found, expected) {
		return none, drift()
	}
	return result, nil
}

func databaseCertificateControllerIssuerReady(raw json.RawMessage) bool {
	var state struct {
		Status struct {
			Conditions []BaoDatabaseDataCertificateCondition `json:"conditions"`
		} `json:"status"`
	}
	if json.Unmarshal(raw, &state) != nil {
		return false
	}
	var ready bool
	for _, condition := range state.Status.Conditions {
		if condition.Type != "Ready" {
			continue
		}
		if ready || condition.Status != "True" || condition.ObservedGeneration != 1 {
			return false
		}
		ready = true
	}
	return ready
}

func readDatabaseCertificateRequest(ctx context.Context, kube kubernetesAPI, requestName string,
) (baoDatabaseDataCertificateRequest, databaseCertificateControllerObservation, error) {
	var request baoDatabaseDataCertificateRequest
	var none databaseCertificateControllerObservation
	path := databaseCertificateControllerCMCollection + "/certificaterequests/" + requestName
	var raw json.RawMessage
	if err := kube.get(ctx, path, &raw); err != nil {
		if errors.Is(err, errKubernetesNotFound) {
			err = ErrBaoDatabaseCertificatePending
		}
		return request, none, err
	}
	if _, err := nativecreate.DecodeObject(raw); err != nil || json.Unmarshal(raw, &request) != nil {
		return request, none, errDatabaseDataCertificate
	}
	return request, databaseCertificateControllerObservation{name: request.Metadata.Name, uid: request.Metadata.UID,
		revision: request.Metadata.ResourceVersion, raw: raw}, nil
}
