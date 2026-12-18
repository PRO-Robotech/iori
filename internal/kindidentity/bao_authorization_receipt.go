// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	vaultAuthorizationReceiptPath = "/api/v1/namespaces/prt-iori/configmaps/" + vaultReceiptMap
	vaultEnrollmentProbePeriod    = 2 * time.Second
)

var errAuthorizationReceiptBindingPending = errors.New("the OpenBao authorization ServiceAccount cannot read the Iori vault enrollment (HTTP 403)")

func openAuthorizationAPI(origin string) (*kubernetesAPI, error) {
	authority, err := platformAPIAuthority(origin)
	if err != nil {
		return nil, err
	}
	api, err := openAPITransport(authority)
	if err != nil {
		return nil, err
	}
	api.projectedToken = readKindIdentityToken
	return api, nil
}

// WaitOpenBaoVaultEnrollment is the read-only init gate for the OpenBao Job.
// Each API request has a bounded lifetime. Only the caller bounds the wait.
func WaitOpenBaoVaultEnrollment(ctx context.Context, origin string) error {
	api, err := openAuthorizationAPI(origin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	_, err = api.waitForVaultEnrollment(ctx, true)
	return err
}

func (api *kubernetesAPI) waitForVaultEnrollment(ctx context.Context, waitForBinding bool) (publishedConfigMap, error) {
	tick := time.NewTicker(vaultEnrollmentProbePeriod)
	defer tick.Stop()
	var uid, attempt string
	for ctx.Err() == nil {
		cm, err := api.readPublicTrust(ctx, vaultReceiptMap)
		if ctx.Err() != nil {
			break
		}
		switch {
		case errors.Is(err, errAuthorizationReceiptBindingPending) && waitForBinding:
			// The parent OpenBao chart is installed before the Iori RoleBinding.
		case errors.Is(err, errKubernetesNotFound) && uid == "":
			waitForBinding = false
		case err != nil:
			return publishedConfigMap{}, err
		default:
			waitForBinding = false
			if !validVaultEnrollmentMetadata(cm.Metadata) || (uid != "" && cm.Metadata.UID != uid) ||
				(attempt != "" && cm.Data["attempt"] != attempt) {
				return publishedConfigMap{}, errors.New("the Kaname vault enrollment identity is invalid or changed")
			}
			if cm.Immutable {
				if !validVaultEnrollment(cm) {
					return publishedConfigMap{}, errors.New("invalid immutable Kaname vault enrollment")
				}
				return cm, nil
			}
			if len(cm.Data) != 0 && (len(cm.Data) != 1 || !vaultEnrollmentClaim(cm).Valid()) {
				return publishedConfigMap{}, errors.New("invalid pending Kaname vault enrollment")
			}
			uid, attempt = cm.Metadata.UID, cm.Data["attempt"]
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	return publishedConfigMap{}, fmt.Errorf("waiting for Kaname vault enrollment: %w", ctx.Err())
}

// The Kubernetes authorizer's denial must identify this exact authenticated
// ServiceAccount and its named GET. A different 403 is a hard failure.
func isAuthorizationReceiptBindingPending(response *http.Response) bool {
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return false
	}
	const limit = 4096
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(raw) > limit {
		return false
	}
	if _, err := jcs.Transform(raw); err != nil {
		return false
	}
	var status struct {
		APIVersion, Kind, Status, Reason, Message string
		Code                                      int
		Details                                   struct{ Group, Kind, Name string }
	}
	if json.Unmarshal(raw, &status) != nil || status.APIVersion != "v1" || status.Kind != "Status" ||
		status.Status != "Failure" || status.Reason != "Forbidden" || status.Code != http.StatusForbidden ||
		status.Details.Group != "" || status.Details.Kind != "configmaps" || status.Details.Name != vaultReceiptMap {
		return false
	}
	role := authorizationControllerRole()
	user := "system:serviceaccount:" + role.Namespace + ":" + role.ServiceAccount
	expected := fmt.Sprintf(`configmaps %q is forbidden: User %q cannot get resource "configmaps" in API group "" in the namespace "prt-iori"`, vaultReceiptMap, user)
	return status.Message == expected || strings.HasPrefix(status.Message, expected+": ")
}

func validVaultEnrollmentMetadata(m configMetadata) bool {
	const prefix = "iori.pro-robotech.io/"
	return m.Name == vaultReceiptMap && m.Namespace == "prt-iori" && m.UID != "" &&
		m.Labels[prefix+"installation-id"] == platformInstallationID &&
		m.Annotations["helm.sh/resource-policy"] == "keep" &&
		m.Annotations[prefix+"portal-client-name"] == vaultPortalClient &&
		m.Annotations[prefix+"kaname-issuer"] == platformLoginIssuer &&
		m.Annotations[prefix+"kaname-audience"] == platformLoginOrigin &&
		m.Annotations[prefix+"portal-oauth-callback"] == vaultPortalCallback &&
		m.Annotations[prefix+"portal-enrollment-purpose"] == string(platformsecrets.OAuthVault)
}

func vaultEnrollmentClaim(cm publishedConfigMap) platformsecrets.OAuthEnrollmentClaim {
	return platformsecrets.OAuthEnrollmentClaim{
		Attempt: cm.Data["attempt"],
		Binding: platformsecrets.OAuthEnrollmentBinding(platformInstallationID, "prt-iori", "iori", vaultReceiptMap, cm.Metadata.UID,
			platformsecrets.OAuthVault, vaultPortalClient, platformLoginIssuer, platformLoginOrigin, vaultPortalCallback),
	}
}

func validVaultEnrollment(cm publishedConfigMap) bool {
	claim := vaultEnrollmentClaim(cm)
	return cm.Immutable && validVaultEnrollmentMetadata(cm.Metadata) && len(cm.Data) == 4 && claim.Valid() &&
		cm.Data["binding"] == claim.Binding && kanameauthority.ValidInteractiveClientID(cm.Data["resource-id"]) &&
		kanameauthority.ValidInteractiveOAuthClientID(cm.Data["client-id"])
}
