// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const kindCSRPath = "/apis/certificates.k8s.io/v1/certificatesigningrequests"

var errKindServingIdentity = errors.New("Kind kubelet serving identity is unconfirmed")

// LoadKindKubeletController only runs in the one-node Kind profile. The
// Kubernetes signer owns the private CA. No key or client CSR is handled here.
func LoadKindKubeletController(origin string) (func(context.Context) error, error) {
	name, hasName := os.LookupEnv("IORI_KIND_KUBELET_NODE")
	uid, hasUID := os.LookupEnv("IORI_KIND_KUBELET_NODE_UID")
	if !hasName && !hasUID {
		return nil, nil
	}
	authority, err := platformAPIAuthority(origin)
	if err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddrPort(authority)
	if err != nil || addr.Port() != 6443 {
		return nil, errKindServingIdentity
	}
	k := kindKubelet{name: name, uid: uid, ip: addr.Addr().String()}
	if !k.valid() {
		return nil, errKindServingIdentity
	}
	return func(ctx context.Context) error {
		api, err := openPlatformAPIOrigin(origin)
		if err != nil {
			return err
		}
		defer api.client.CloseIdleConnections()
		return k.reconcile(ctx, api)
	}, nil
}

func (k kindKubelet) reconcile(ctx context.Context, api *kubernetesAPI) error {
	// Only the serving signer can be considered. Never act on a partial list.
	u := api.origin
	u.Path = kindCSRPath
	u.RawQuery = url.Values{"fieldSelector": {"spec.signerName=" + kubeletSigner}, "limit": {"8"}}.Encode()
	var list struct {
		APIVersion, Kind string
		Metadata         struct{ ResourceVersion, Continue string }
		Items            []kindServingCSR
	}
	if _, err := api.requestAt(ctx, http.MethodGet, u, "", http.StatusOK, nil, &list); err != nil {
		return err
	}
	if list.APIVersion != "certificates.k8s.io/v1" || list.Kind != "CertificateSigningRequestList" ||
		list.Metadata.ResourceVersion == "" || list.Metadata.Continue != "" || len(list.Items) > 8 {
		return errKindServingIdentity
	}
	var pin *kindServingCSR
	for i := range list.Items {
		c := &list.Items[i]
		if c.Spec.SignerName != kubeletSigner || c.Spec.Username != "system:node:"+k.name || !c.pending() ||
			!kindServingRequest.MatchString(c.Metadata.Name) || !jwsv1.ValidJTI(c.Metadata.UID) ||
			time.Since(c.Metadata.CreationTimestamp) >= 15*time.Minute {
			continue
		}
		if pin != nil {
			return errKindServingIdentity
		}
		pin = c
	}
	if pin == nil {
		return nil
	}
	path := kindCSRPath + "/" + pin.Metadata.Name
	var cur kindServingCSR
	if err := api.get(ctx, path, &cur); err != nil {
		return err
	}
	if cur.Metadata.Name != pin.Metadata.Name || cur.Metadata.UID != pin.Metadata.UID ||
		cur.Metadata.ResourceVersion != pin.Metadata.ResourceVersion || !cur.pending() {
		return errKindServingIdentity
	}
	var node kindServingNode
	if err := api.get(ctx, "/api/v1/nodes/"+k.name, &node); err != nil {
		return err
	}
	if !k.matches(node) || !k.matchesCSR(cur, node.Metadata.CreationTimestamp, time.Now()) {
		return errKindServingIdentity
	}
	body, err := cur.approval()
	if err != nil {
		return err
	}
	// A conditional write can succeed even when the response is lost.
	// Confirm the same request by identity and never retry a stale patch.
	writeErr := api.request(ctx, http.MethodPatch, path+"/approval", body, nil)
	var saved kindServingCSR
	err = api.get(ctx, path, &saved)
	if err != nil || saved.Metadata.Name != cur.Metadata.Name || saved.Metadata.UID != cur.Metadata.UID ||
		saved.Metadata.ResourceVersion == cur.Metadata.ResourceVersion || !saved.confirmed() ||
		!bytes.Equal(saved.Spec.Request, cur.Spec.Request) || !k.matchesCSR(saved, node.Metadata.CreationTimestamp, time.Now()) {
		return errors.Join(errKindServingIdentity, err, writeErr)
	}
	return ctx.Err()
}
