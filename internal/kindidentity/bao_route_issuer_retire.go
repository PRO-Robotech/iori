// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

// RetireAssigned requires the central decision to name the exact Issuer
// already recorded in the local journal, including after Kubernetes deletes it.
func (o *ManagedHTTPSIssuerOwner) RetireAssigned(ctx context.Context, original *kubeobserve.ManagedHTTPSRoute,
	oldIssuerUID string, checkRetired func(context.Context) error,
) error {
	plan := original.IssuerPlan()
	if !entityID.MatchString(oldIssuerUID) || !o.validIssuerCall(ctx, plan, checkRetired) {
		return errors.New("invalid authorized managed HTTPS issuer retirement")
	}
	kube, err := o.routeIssuerKubernetes(ctx)
	if err != nil {
		return err
	}
	check := func(ctx context.Context) error {
		if err := kube.verifyRetiringRouteIssuerParents(ctx, plan); err != nil {
			return err
		}
		return checkRetired(ctx)
	}
	if err := check(ctx); err != nil {
		return err
	}
	state, err := o.openRouteIssuerState(plan)
	if err != nil {
		return err
	}
	defer state.release()
	if state.receipt.Binding != state.binding {
		return errors.New("managed HTTPS issuer retirement lacks the exact enrollment receipt")
	}
	if state.receipt.Claims["Issuer"].UID != oldIssuerUID {
		return errors.New("managed HTTPS issuer retirement does not match the enrolled Issuer UID")
	}
	objects := routeIssuerObjects(plan, o.vaultCA)
	deletes, err := state.retiringRouteIssuerObjects(ctx, kube, objects)
	if err != nil {
		return err
	}
	roles, err := routeIssuerOpenBaoRoles(plan, state.receipt.Authority)
	if err != nil {
		return err
	}
	for _, role := range roles {
		exists, err := o.readRetiringRouteIssuerRole(ctx, role, state.receipt.Authority.valid())
		if err != nil {
			return err
		}
		if exists && state.receipt.Retired {
			return errors.New("an OpenBao role reappeared after managed HTTPS retirement")
		}
	}
	if state.receipt.Retired {
		return nil
	}
	if err := check(ctx); err != nil {
		return err
	}
	state.receipt.Retiring = true
	if err := state.save(); err != nil {
		return err
	}
	// Withdraw the Issuer and TokenRequest grant before deleting its ServiceAccount.
	for _, pending := range slices.Backward(deletes) {
		if err := check(ctx); err != nil {
			return err
		}
		if err := kube.deleteRouteIssuerObject(ctx, pending); err != nil {
			return err
		}
	}
	if err := confirmRouteIssuerObjectsAbsent(ctx, kube, objects); err != nil {
		return err
	}
	checkSigningRetired := func(ctx context.Context) error {
		if err := confirmRouteIssuerObjectsAbsent(ctx, kube, objects[:1]); err != nil {
			return err
		}
		return check(ctx)
	}
	// Close login before removing the signing role. OpenBao already-issued
	// batch tokens lose the sign endpoint when the final role is removed.
	for _, role := range slices.Backward(roles) {
		if err := o.deleteRouteIssuerRole(ctx, role, state.receipt.Authority.valid(), checkSigningRetired); err != nil {
			return err
		}
	}
	if err := check(ctx); err != nil {
		return err
	}
	state.receipt.Retired = true
	return state.save()
}

type routeIssuerDelete struct{ path, uid, resourceVersion string }

func (s *routeIssuerState) retiringRouteIssuerObjects(ctx context.Context, api kubernetesAPI, objects []routeIssuerObject) ([]routeIssuerDelete, error) {
	var pending []routeIssuerDelete
	for _, object := range objects {
		var raw json.RawMessage
		if err := api.get(ctx, object.path(), &raw); errors.Is(err, errKubernetesNotFound) {
			continue
		} else if err != nil {
			return nil, err
		}
		if s.receipt.Retired {
			return nil, errors.New("a Kubernetes object reappeared after managed HTTPS retirement")
		}
		claim := s.receipt.Claims[object.kind]
		if err := s.confirm(object, claim, raw, nil); err != nil {
			return nil, err
		}
		// confirm checked all fields against the originally dispatched object
		// and recorded its UID before this code uses the opaque version.
		var current struct{ Metadata configMetadata }
		if json.Unmarshal(raw, &current) != nil {
			return nil, errors.New("invalid Kubernetes managed HTTPS retirement version")
		}
		pending = append(pending, routeIssuerDelete{object.path(), current.Metadata.UID, current.Metadata.ResourceVersion})
	}
	return pending, nil
}

func (api kubernetesAPI) deleteRouteIssuerObject(ctx context.Context, pending routeIssuerDelete) error {
	body, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": map[string]string{
		"uid": pending.uid, "resourceVersion": pending.resourceVersion,
	}})
	if err != nil {
		return errors.New("encode Kubernetes managed HTTPS retirement preconditions")
	}
	writeErr := api.request(ctx, http.MethodDelete, pending.path, body, nil)
	var raw json.RawMessage
	readErr := api.get(ctx, pending.path, &raw)
	if errors.Is(readErr, errKubernetesNotFound) {
		return ctx.Err()
	}
	return errors.Join(kubeobserve.ErrManagedHTTPSPending, writeErr, readErr)
}

func confirmRouteIssuerObjectsAbsent(ctx context.Context, api kubernetesAPI, objects []routeIssuerObject) error {
	for _, object := range objects {
		var raw json.RawMessage
		if err := api.get(ctx, object.path(), &raw); !errors.Is(err, errKubernetesNotFound) {
			return errors.Join(kubeobserve.ErrManagedHTTPSPending, err)
		}
	}
	return ctx.Err()
}

func (api kubernetesAPI) verifyRetiringRouteIssuerParents(ctx context.Context, p kubeobserve.ManagedHTTPSIssuerPlan) error {
	for _, parent := range []struct{ path, kind, uid string }{
		{"/api/v1/namespaces/" + p.Namespace, "Namespace", p.Deployment.NamespaceUID},
		{"/apis/apps/v1/namespaces/" + p.Namespace + "/deployments/" + p.Deployment.Name, "Deployment", p.Deployment.UID},
	} {
		var raw json.RawMessage
		if err := api.get(ctx, parent.path, &raw); errors.Is(err, errKubernetesNotFound) {
			continue
		} else if err != nil {
			return err
		}
		object, err := nativecreate.DecodeObject(raw)
		meta, _ := object["metadata"].(map[string]any)
		if err != nil || object["kind"] != parent.kind || meta["uid"] != parent.uid {
			return fmt.Errorf("managed HTTPS retirement encountered a replacement Kubernetes %s", parent.kind)
		}
	}
	return ctx.Err()
}

func (o *ManagedHTTPSIssuerOwner) readRetiringRouteIssuerRole(ctx context.Context, role routeIssuerOpenBaoRole, claimed bool) (bool, error) {
	current, err := routeIssuerBaoRequest(ctx, o.reader, http.MethodGet, role.path, nil)
	if errors.Is(err, errManagedHTTPSBaoMissing) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !claimed || !role.matches(current, role.parameters) {
		return false, errors.New("managed HTTPS retirement encountered a changed OpenBao role")
	}
	return true, nil
}

func (o *ManagedHTTPSIssuerOwner) deleteRouteIssuerRole(ctx context.Context, role routeIssuerOpenBaoRole, claimed bool, check routeIssuerCheck) error {
	exists, err := o.readRetiringRouteIssuerRole(ctx, role, claimed)
	if err != nil || !exists {
		return err
	}
	if err := check(ctx); err != nil {
		return err
	}
	_, writeErr := routeIssuerBaoRequest(ctx, o.writer, http.MethodDelete, role.path, nil)
	exists, err = o.readRetiringRouteIssuerRole(ctx, role, claimed)
	if err == nil && !exists {
		return ctx.Err()
	}
	return errors.Join(kubeobserve.ErrManagedHTTPSPending, writeErr, err)
}
