// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"time"
)

const databaseCertificateDataReaderUIDAnnotation = "iori.pro-robotech.io/database-data-reader-uid"

func databaseCertificateReadGrant(certificate BaoDatabaseDataCertificate, certificateUID, dataReaderUID string,
) (databaseCertificateControllerObject, databaseCertificateControllerObject) {
	const rbacVersion = databaseCertificateControllerRBACGroup + "/v1"
	name := certificate.Spec.SecretName
	owner := baoDatabaseDataCertificateOwnerReference{APIVersion: databaseDataCertificateVersion, Kind: "Certificate",
		Name: certificate.Metadata.Name, UID: certificateUID}
	metadata := BaoDatabaseDataCertificateMetadata{Name: name, Namespace: databaseDataCertificateNamespace,
		OwnerReferences: []baoDatabaseDataCertificateOwnerReference{owner},
		Annotations: map[string]string{
			databaseDataCertPublicationPin:             certificate.Metadata.Annotations[databaseDataCertPublicationPin],
			databaseDataCertEnrollmentPin:              certificate.Metadata.Annotations[databaseDataCertEnrollmentPin],
			databaseCertificateDataReaderUIDAnnotation: dataReaderUID,
		}}
	role := databaseCertificateControllerObject{kind: "Role", name: name, collection: databaseCertificateControllerRBACCollection + "/roles",
		document: map[string]any{"apiVersion": rbacVersion, "kind": "Role", "metadata": metadata,
			"rules": []map[string][]string{{"apiGroups": {""}, "resources": {"secrets"}, "resourceNames": {name}, "verbs": {"get"}}}}}
	binding := databaseCertificateControllerObject{kind: "RoleBinding", name: name, collection: databaseCertificateControllerRBACCollection + "/rolebindings",
		document: map[string]any{"apiVersion": rbacVersion, "kind": "RoleBinding", "metadata": metadata,
			"roleRef":  map[string]string{"apiGroup": databaseCertificateControllerRBACGroup, "kind": "Role", "name": name},
			"subjects": []map[string]string{{"kind": "ServiceAccount", "namespace": databaseCertificateDataReaderNamespace, "name": databaseCertificateDataReaderAccount}}}}
	return role, binding
}

func reconcileDatabaseCertificateReadGrant(ctx context.Context, kube kubernetesAPI, certificate BaoDatabaseDataCertificate,
	certificateUID, dataReaderUID string, ownedUIDs map[string]bool, create bool, check func(context.Context) (time.Time, error),
) error {
	role, binding := databaseCertificateReadGrant(certificate, certificateUID, dataReaderUID)
	bindingSeen, err := readDatabaseCertificateObject(ctx, kube, binding)
	missingBinding := errors.Is(err, errKubernetesNotFound)
	if err != nil && !missingBinding {
		return err
	}
	checkRole := func(ctx context.Context) (time.Time, error) {
		// Creating a Role can activate an existing RoleBinding. Recheck that
		// the binding is still absent before creating the Role.
		if _, err := readDatabaseCertificateObject(ctx, kube, binding); !errors.Is(err, errKubernetesNotFound) {
			if err != nil {
				return time.Time{}, err
			}
			return time.Time{}, ErrBaoDatabaseCertificatePending
		}
		return check(ctx)
	}
	roleSeen, err := ensureDatabaseCertificateObject(ctx, kube, role, create && missingBinding, checkRole)
	if err != nil {
		if !missingBinding && errors.Is(err, ErrBaoDatabaseCertificatePending) {
			return errDatabaseDataCertificate
		}
		return err
	}
	if ownedUIDs[roleSeen.uid] {
		return errDatabaseDataCertificate
	}
	checkBinding := func(ctx context.Context) (time.Time, error) {
		// Re-read the exact Role before granting access. Admission keeps the
		// Role immutable and reserves both names for this controller.
		if err := recheckDatabaseCertificateObservation(ctx, kube, role, roleSeen); err != nil {
			return time.Time{}, err
		}
		return check(ctx)
	}
	if missingBinding {
		bindingSeen, err = ensureDatabaseCertificateObject(ctx, kube, binding, create, checkBinding)
		if err != nil {
			return err
		}
	}
	if ownedUIDs[bindingSeen.uid] || bindingSeen.uid == roleSeen.uid {
		return errDatabaseDataCertificate
	}
	if err := recheckDatabaseCertificateObservation(ctx, kube, binding, bindingSeen); err != nil {
		return err
	}
	until, err := checkBinding(ctx)
	if err != nil {
		return err
	}
	return checkDatabaseEnrollmentDeadline(ctx, until)
}
