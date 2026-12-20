// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// BeginDeliveryMaterialCreate registers the exact in-flight native CREATE.
// The publisher supplies authenticated-principal metadata and no bearer.
type BeginDeliveryMaterialCreate func(context.Context, PreparedDeliveryMaterialCreate) (finish func(), err error)

// PreparedDeliveryMaterialCreate binds protected delivery content, the
// intended Kubernetes lifetimes and the principal used to submit its POST.
type PreparedDeliveryMaterialCreate struct {
	Scope               workloaddelivery.Scope
	DeploymentUID       string
	JobRunKey           string
	JobDefinitionDigest string
	Name                string
	MaterialDigest      string
	ObjectDigest        string
	Actor               PreparedWorkloadCreateActor
}

func (p PreparedDeliveryMaterialCreate) Valid() bool {
	if !p.Scope.Valid() || !ids.IsValid(p.Scope.AccountID, "acc") || !ids.IsValid(p.Scope.ProjectID, "prj") ||
		p.Scope.NamespaceUID == p.Scope.ServiceAccountUID || !matchesDeliveryMaterialName(p.Name, p.MaterialDigest) ||
		!workloaddelivery.ValidMaterialDigest(p.ObjectDigest) || !p.Actor.valid() {
		return false
	}
	if p.JobRunKey != "" || p.JobDefinitionDigest != "" {
		return p.DeploymentUID == "" && jwsv1.ValidID(p.JobRunKey) && workloaddelivery.ValidMaterialDigest(p.JobDefinitionDigest)
	}
	return p.DeploymentUID != p.Scope.NamespaceUID && p.DeploymentUID != p.Scope.ServiceAccountUID && jwsv1.ValidJTI(p.DeploymentUID)
}

// MatchesObject checks that the final immutable ConfigMap has exactly the
// approved bytes and that its delivery profile still identifies this scope.
func (p PreparedDeliveryMaterialCreate) MatchesObject(object nativecreate.FinalObject) bool {
	if object.Kind != "ConfigMap" || object.Name != p.Name || object.Namespace != p.Scope.AccountID ||
		object.Digest != p.ObjectDigest || len(object.ConfigMapData) != 2 {
		return false
	}
	config := []byte(object.ConfigMapData[workloaddelivery.ConfigFileName])
	ownerCA := []byte(object.ConfigMapData[workloaddelivery.OwnerCAFileName])
	scope, valid := preparedDeliveryMaterialScope(ProfileIdentityQuery{
		ClusterID: p.Scope.ClusterID, AccountID: p.Scope.AccountID, ApplicationID: p.Scope.ApplicationID,
		NamespaceUID: UID(p.Scope.NamespaceUID), ServiceAccountUID: UID(p.Scope.ServiceAccountUID),
	}, p.Name, p.MaterialDigest, config, ownerCA)
	return valid && scope == p.Scope
}

// EnsureDeliveryMaterial publishes the immutable ConfigMap for an authorized
// protected workload delivery plan. The profile credential needs the identity
// GETs, ConfigMap GET and admission-scoped ConfigMap CREATE. A readback of the
// exact material, bracketed by the two live parent lifetimes, confirms success.
func (r *ProfileIdentityReader) EnsureDeliveryMaterial(ctx context.Context, query ProfileIdentityQuery,
	name, digest string, config, ownerCA []byte,
) error {
	return r.ensureDeliveryMaterial(ctx, query, config, ownerCA, PreparedDeliveryMaterialCreate{Name: name, MaterialDigest: digest}, nil)
}

// EnsureDeliveryMaterialWithAdmission registers the exact Deployment and
// immutable ConfigMap before submitting CREATE to the installed webhook.
func (r *ProfileIdentityReader) EnsureDeliveryMaterialWithAdmission(ctx context.Context, query ProfileIdentityQuery,
	name, digest string, config, ownerCA []byte, deploymentUID string, begin BeginDeliveryMaterialCreate,
) error {
	if begin == nil || !jwsv1.ValidJTI(deploymentUID) {
		return ErrInvalidConfig
	}
	return r.ensureDeliveryMaterial(ctx, query, config, ownerCA,
		PreparedDeliveryMaterialCreate{Name: name, MaterialDigest: digest, DeploymentUID: deploymentUID}, begin)
}

// EnsureJobDeliveryMaterialWithAdmission registers the exact accepted run
// before CREATE. Its protected ConfigMap is required before a Job can exist.
func (r *ProfileIdentityReader) EnsureJobDeliveryMaterialWithAdmission(ctx context.Context, query ProfileIdentityQuery,
	name, digest string, config, ownerCA []byte, runKey, definition string, begin BeginDeliveryMaterialCreate,
) error {
	if begin == nil || !jwsv1.ValidID(runKey) || !workloaddelivery.ValidMaterialDigest(definition) {
		return ErrInvalidConfig
	}
	return r.ensureDeliveryMaterial(ctx, query, config, ownerCA, PreparedDeliveryMaterialCreate{
		Name: name, MaterialDigest: digest, JobRunKey: runKey, JobDefinitionDigest: definition,
	}, begin)
}

func (r *ProfileIdentityReader) ensureDeliveryMaterial(ctx context.Context, query ProfileIdentityQuery,
	config, ownerCA []byte, preparation PreparedDeliveryMaterialCreate, begin BeginDeliveryMaterialCreate,
) error {
	if r == nil || r.http == nil || ctx == nil {
		return ErrInvalidConfig
	}
	if !r.validIdentityQuery(query) {
		return ErrInvalidProfileIdentityQuery
	}
	if !validDeliveryMaterialSize(config, ownerCA) {
		return ErrInvalidConfig
	}
	config, ownerCA = bytes.Clone(config), bytes.Clone(ownerCA)
	name := preparation.Name
	scope, valid := preparedDeliveryMaterialScope(query, name, preparation.MaterialDigest, config, ownerCA)
	if !valid {
		return ErrInvalidConfig
	}

	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return err
	}
	if err := r.checkProfileIdentity(ctx, credential, query); err != nil {
		return err
	}
	material, found, err := r.readConfigMapMaterial(ctx, credential, query.AccountID, name)
	if err != nil {
		return err
	}
	if !found {
		preparation.Scope = scope
		if err := r.createDeliveryMaterial(ctx, credential, preparation, config, ownerCA, begin); err != nil {
			return err
		}
		material, found, err = r.readConfigMapMaterial(ctx, credential, query.AccountID, name)
		if err != nil {
			return err
		}
		if !found {
			return unavailable(ctx)
		}
	}
	if !bytes.Equal(material.Config, config) || !bytes.Equal(material.OwnerCA, ownerCA) {
		return ErrProfileIdentityMismatch
	}
	return r.checkProfileIdentity(ctx, credential, query)
}

func preparedDeliveryMaterialScope(query ProfileIdentityQuery, name, digest string, config, ownerCA []byte) (workloaddelivery.Scope, bool) {
	if !validDeliveryMaterialSize(config, ownerCA) || !matchesDeliveryMaterialName(name, digest) ||
		digest != workloaddelivery.ProtectedMaterialDigest(config, ownerCA) {
		return workloaddelivery.Scope{}, false
	}
	file, err := workloaddelivery.DecodeFileConfig(config)
	if err != nil || file.Protected == nil || !file.ApprovedPaths() || file.Delivery.Validate() != nil {
		return workloaddelivery.Scope{}, false
	}
	scope := file.Delivery.Scope
	return scope, scope.ClusterID == query.ClusterID && scope.AccountID == query.AccountID && scope.ApplicationID == query.ApplicationID &&
		scope.NamespaceUID == string(query.NamespaceUID) && scope.ServiceAccountUID == string(query.ServiceAccountUID) &&
		publicDeliveryOwnerCA(ownerCA)
}

func validDeliveryMaterialSize(config, ownerCA []byte) bool {
	return len(config) > 0 && len(config) <= workloaddelivery.MaxFileConfigBytes && len(ownerCA) > 0 &&
		len(ownerCA) <= maxDeliveryMaterialBytes-len(config)
}

func matchesDeliveryMaterialName(name, digest string) bool {
	if !workloaddelivery.ValidMaterialDigest(digest) {
		return false
	}
	hexDigest := strings.TrimPrefix(digest, "sha256:")
	return name == "iori-delivery."+hexDigest[:32]+"."+hexDigest[32:]
}

func publicDeliveryOwnerCA(raw []byte) bool {
	remaining := bytes.TrimSpace(raw)
	if len(remaining) == 0 {
		return false
	}
	for len(remaining) != 0 {
		block, next := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			!bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) ||
			bytes.Count(remaining[:len(remaining)-len(next)], []byte("-----BEGIN ")) != 1 {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		remaining = bytes.TrimSpace(next)
	}
	return true
}

// createDeliveryMaterial decides whether to read back the candidate. The GET
// confirms publication, including when the CREATE response is lost.
func (r *ProfileIdentityReader) createDeliveryMaterial(ctx context.Context, credential string, prepared PreparedDeliveryMaterialCreate,
	config, ownerCA []byte, begin BeginDeliveryMaterialCreate,
) error {
	namespace := prepared.Scope.AccountID
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "immutable": true,
		"metadata": map[string]string{"name": prepared.Name, "namespace": namespace},
		"data":     map[string]string{workloaddelivery.ConfigFileName: string(config), workloaddelivery.OwnerCAFileName: string(ownerCA)},
	})
	if err != nil {
		return ErrInvalidConfig
	}
	endpoint := r.origin
	endpoint.Path = "/api/v1/namespaces/" + namespace + "/configmaps"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return ErrInvalidConfig
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Content-Type", "application/json")
	if begin != nil {
		prepared.Actor, err = preparedWorkloadCreateActor(credential)
		if err != nil {
			return err
		}
		prepared.ObjectDigest, err = nativecreate.Digest(body)
		if err != nil || !prepared.Valid() {
			return ErrInvalidConfig
		}
		finish, err := begin(ctx, prepared)
		if err != nil {
			return err
		}
		if finish == nil {
			return ErrInvalidConfig
		}
		defer finish()
		req.Header.Set("User-Agent", nativecreate.FieldManager)
	}
	response, err := r.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return unavailable(ctx)
		}
		return nil
	}
	defer response.Body.Close()
	status := response.StatusCode
	if status == http.StatusCreated || status == http.StatusConflict || status >= 500 && status < 600 {
		return nil
	}
	return ErrUnavailable
}
