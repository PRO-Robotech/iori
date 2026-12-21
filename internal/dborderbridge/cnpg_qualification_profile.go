// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	maxQualificationResource = 4 << 20
	qualificationAdmission   = "admissionregistration.k8s.io/v1"
	qualificationRBAC        = "rbac.authorization.k8s.io/v1"
	qualificationCRD         = "apiextensions.k8s.io/v1"
)

var (
	qualificationLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	qualificationToken = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
)

// CNPGQualificationProfileConfig selects the current installed resources on a
// trusted Kubernetes API. Enroll a dedicated read-only credential with named
// get grants. The immutable ProfileConfigMap is pinned by UID. It contains
// profile.json for an exact Environment or installation-profile.json for the
// installed prt-cnpg controller. The installation operator enrolls the guard
// only after the native checks in deploy/database-qualification.
type CNPGQualificationProfileConfig struct {
	Origin, CAFile   string
	RootCAs          *x509.CertPool
	ServerSPKISHA256 [sha256.Size]byte
	Timeout          time.Duration
	Credentials      func(context.Context) (string, error)
	Namespace        dbordereffect.NamespaceTarget
	Actor            dbordereffect.WriterIdentity
	Managed          bool
	ServerCA         *CNPGQualificationServerCA
	ReadServerCert   ReadCNPGServerCertificate
	Migration        *CNPGMigrationInstallation

	ProfileConfigMap, ProfileConfigMapUID                    string
	GuardName, LiveWebhookConfig                             string
	CNPGValidatingWebhookConfig, CNPGMutatingWebhookConfig   string
	OperatorNamespace, OperatorDeployment, OperatorContainer string
}

type CNPGQualificationProfileReader struct {
	config CNPGQualificationProfileConfig
	api    url.URL
	client *http.Client
}

func NewCNPGQualificationProfileReader(cfg CNPGQualificationProfileConfig) (*CNPGQualificationProfileReader, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Origin)
	if err != nil || origin != cfg.Origin || cfg.CAFile == "" || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) || cfg.Credentials == nil || cfg.Timeout <= 0 || cfg.Timeout > 30*time.Second ||
		!validQualificationNamespace(cfg.Namespace) || !jwsv1.ValidJTI(cfg.ProfileConfigMapUID) ||
		!qualificationLabel.MatchString(cfg.OperatorNamespace) || !qualificationLabel.MatchString(cfg.OperatorContainer) {
		return nil, dborderowner.ErrInvalid
	}
	if cfg.ServerCA != nil {
		if !cfg.Managed || !cfg.ServerCA.valid(cfg.Namespace) {
			return nil, dborderowner.ErrInvalid
		}
		serverCA := *cfg.ServerCA
		cfg.ServerCA = &serverCA
	} else if cfg.ReadServerCert != nil {
		return nil, dborderowner.ErrInvalid
	}
	if cfg.Migration != nil {
		if !cfg.Managed || cfg.ServerCA == nil || !cfg.Migration.valid() {
			return nil, dborderowner.ErrInvalid
		}
		migration := *cfg.Migration
		cfg.Migration = &migration
	}
	if _, ok := qualificationServiceAccount(cfg.Namespace.Namespace, cfg.Actor); !ok {
		return nil, dborderowner.ErrInvalid
	}
	if cfg.Managed && (cfg.Namespace.Namespace != "prt-cnpg" || cfg.Actor.Username != dbordereffect.CNPGQualificationActorUsername ||
		cfg.ProfileConfigMap != dbordereffect.CNPGQualificationProfile || cfg.GuardName != dbordereffect.CNPGQualificationGuardName(cfg.Namespace.NamespaceUID, cfg.Actor.UID)) {
		return nil, dborderowner.ErrInvalid
	}
	for _, name := range []string{cfg.ProfileConfigMap, cfg.GuardName, cfg.LiveWebhookConfig, cfg.CNPGValidatingWebhookConfig,
		cfg.CNPGMutatingWebhookConfig, cfg.OperatorDeployment} {
		if !qualificationObjectName(name) {
			return nil, dborderowner.ErrInvalid
		}
	}
	api, err := url.Parse(origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	transport, err := dbordereffect.NewCNPGKubernetesTransport(cfg.CAFile, cfg.RootCAs, cfg.ServerSPKISHA256)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	// Reuse the authenticated connection for the named read-only GETs.
	transport.DisableKeepAlives = false
	return &CNPGQualificationProfileReader{config: cfg, api: *api, client: &http.Client{Transport: transport, Timeout: cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// CloseIdleConnections releases the scoped reader's transport after a
// controller observation. It does not cancel concurrent requests.
func (r *CNPGQualificationProfileReader) CloseIdleConnections() {
	if r != nil && r.client != nil {
		r.client.CloseIdleConnections()
	}
}

func validQualificationNamespace(ns dbordereffect.NamespaceTarget) bool {
	a := ns.Scope.Address
	return jwsv1.ValidID(ns.Scope.InstallationID) && jwsv1.ValidID(a.AccountID) && jwsv1.ValidID(a.ProjectID) &&
		jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID) &&
		jwsv1.ValidID(ns.ClusterID) && qualificationLabel.MatchString(ns.Namespace) && jwsv1.ValidJTI(ns.NamespaceUID)
}

func qualificationObjectName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !qualificationLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func qualificationServiceAccount(namespace string, identity dbordereffect.WriterIdentity) (string, bool) {
	name, ok := strings.CutPrefix(identity.Username, "system:serviceaccount:"+namespace+":")
	return name, ok && qualificationObjectName(name) && name != "default" && jwsv1.ValidJTI(identity.UID)
}

type qualificationResource struct {
	version, kind, resource string
	namespace, name, uid    string
}

func (r qualificationResource) path() string {
	prefix := "/apis/" + r.version
	if r.version == "v1" {
		prefix = "/api/v1"
	}
	if r.namespace != "" {
		prefix += "/namespaces/" + r.namespace
	}
	return prefix + "/" + r.resource + "/" + r.name
}

type qualificationMetadata struct {
	Name, Namespace, UID, ResourceVersion string
	Generation                            int64
	Labels                                map[string]string
	Annotations                           map[string]string
	OwnerReferences                       []json.RawMessage
	DeletionTimestamp                     *time.Time
	DeletionGracePeriodSeconds            *int64
}

type qualificationObservation struct {
	Metadata qualificationMetadata
	Material map[string]json.RawMessage
	Status   json.RawMessage
	Raw      json.RawMessage
}

// Read derives the profile from live native evidence on every call. The
// ConfigMap enrolls profile.json, with AdmissionProfileDigest left empty or
// pinned to the live digest. The returned digest measures the actual installed
// resources and the observed policy generation.
func (r *CNPGQualificationProfileReader) Read(ctx context.Context) (dbordereffect.CNPGOrderPlanProfile, error) {
	var empty dbordereffect.CNPGOrderPlanProfile
	if r == nil || r.client == nil {
		return empty, dborderowner.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	token, err := r.config.Credentials(ctx)
	if err != nil || ctx.Err() != nil || len(token) > 16<<10 || !qualificationToken.MatchString(token) {
		return empty, dborderowner.ErrUnavailable
	}
	cfg := r.config
	ns := cfg.Namespace.Namespace
	read := func(resource qualificationResource) (qualificationObservation, error) {
		return r.read(ctx, token, resource)
	}
	namespace := qualificationResource{"v1", "Namespace", "namespaces", "", ns, cfg.Namespace.NamespaceUID}
	policy := qualificationResource{qualificationAdmission, "ValidatingAdmissionPolicy", "validatingadmissionpolicies", "", cfg.GuardName, ""}
	activeNamespace, err := read(namespace)
	if err != nil || !activeQualificationNamespace(activeNamespace) {
		return empty, dborderowner.ErrUnavailable
	}
	activePolicy, err := read(policy)
	if err != nil || !activeQualificationPolicy(activePolicy) {
		return empty, dborderowner.ErrUnavailable
	}
	if cfg.Managed && !r.exactManagedQualificationPolicy(activePolicy) {
		return empty, dborderowner.ErrDenied
	}
	configMap, err := read(qualificationResource{"v1", "ConfigMap", "configmaps", ns, cfg.ProfileConfigMap, cfg.ProfileConfigMapUID})
	if err != nil {
		return empty, err
	}
	if cfg.Managed && !qualificationHelmObject(configMap, "cnpg", ns) {
		return empty, dborderowner.ErrDenied
	}
	profile, installationProfile, err := qualificationProfile(configMap)
	if err != nil || profile.MigrationBootstrap || profile.ExporterTLS {
		return empty, dborderowner.ErrDenied
	}
	writerNamespace, writer, writerOK := dbordereffect.CNPGWriterServiceAccount(ns, profile.Writer)
	if installationProfile {
		if ns != "prt-cnpg" || profile.Namespace != (dbordereffect.NamespaceTarget{}) ||
			profile.Writer != (dbordereffect.WriterIdentity{}) || profile.AccountCA != (dbordereffect.CNPGAccountCAEnrollment{}) {
			return empty, dborderowner.ErrDenied
		}
		writerNamespace, writer, writerOK = "prt-iori", "iori-controller", true
		profile.Namespace = cfg.Namespace
		profile.Writer.Username = "system:serviceaccount:" + writerNamespace + ":" + writer
		if cfg.ServerCA != nil {
			profile.AccountCA = cfg.ServerCA.accountEnrollment(cfg.Namespace)
			profile.RestrictRuntimeHBA = true
			profile.ExporterTLS = true
			profile.MigrationBootstrap = cfg.Migration != nil
		}
	} else if cfg.ServerCA != nil {
		return empty, dborderowner.ErrDenied
	}
	actor, _ := qualificationServiceAccount(ns, cfg.Actor)
	if profile.Namespace != cfg.Namespace || !writerOK || profile.Writer.Username == cfg.Actor.Username || profile.Writer.UID == cfg.Actor.UID {
		return empty, dborderowner.ErrDenied
	}
	writerAccount := qualificationResource{"v1", "ServiceAccount", "serviceaccounts", writerNamespace, writer, profile.Writer.UID}
	resources := []qualificationResource{
		{"v1", "ServiceAccount", "serviceaccounts", ns, actor, cfg.Actor.UID},
		writerAccount,
		{qualificationAdmission, "ValidatingAdmissionPolicyBinding", "validatingadmissionpolicybindings", "", cfg.GuardName, ""},
		{qualificationRBAC, "Role", "roles", ns, cfg.GuardName, ""},
		{qualificationRBAC, "RoleBinding", "rolebindings", ns, cfg.GuardName, ""},
		{qualificationAdmission, "ValidatingWebhookConfiguration", "validatingwebhookconfigurations", "", cfg.LiveWebhookConfig, ""},
		{qualificationAdmission, "ValidatingWebhookConfiguration", "validatingwebhookconfigurations", "", cfg.CNPGValidatingWebhookConfig, ""},
		{qualificationAdmission, "MutatingWebhookConfiguration", "mutatingwebhookconfigurations", "", cfg.CNPGMutatingWebhookConfig, ""},
		{qualificationCRD, "CustomResourceDefinition", "customresourcedefinitions", "", "clusters.postgresql.cnpg.io", ""},
		{qualificationCRD, "CustomResourceDefinition", "customresourcedefinitions", "", "databases.postgresql.cnpg.io", ""},
		{qualificationCRD, "CustomResourceDefinition", "customresourcedefinitions", "", "databaseroles.postgresql.cnpg.io", ""},
		{"apps/v1", "Deployment", "deployments", cfg.OperatorNamespace, cfg.OperatorDeployment, ""},
	}
	hash := sha256.New()
	_, _ = io.WriteString(hash, "iori/database/cnpg/live-admission-profile/v1\x00"+configMap.Metadata.UID+"\x00")
	if cfg.ServerCA != nil {
		issuerResource := qualificationResource{cnpgServerCertificateVersion, "Issuer", "issuers", ns, cfg.ServerCA.IssuerName, cfg.ServerCA.IssuerUID}
		issuer, err := read(issuerResource)
		if err != nil || !cnpgServerIssuerReady(issuer) {
			return empty, dborderowner.ErrUnavailable
		}
		caResource := qualificationResource{"v1", "Secret", "secrets", ns, cfg.ServerCA.SecretName, cfg.ServerCA.SecretUID}
		ca, err := read(caResource)
		if err != nil {
			return empty, err
		}
		if _, err := cnpgServerPublicCA(ca, cfg.ServerCA.RootDERSHA256); err != nil {
			return empty, err
		}
		recordQualificationResource(hash, issuerResource, issuer)
		recordQualificationResource(hash, caResource, ca)
	}
	recordQualificationResource(hash, namespace, activeNamespace)
	recordQualificationResource(hash, policy, activePolicy)
	for _, resource := range resources {
		observed, err := read(resource)
		if err != nil {
			return empty, err
		}
		if resource == writerAccount && installationProfile {
			profile.Writer.UID = observed.Metadata.UID
			if profile.Writer.UID == cfg.Actor.UID || profile.Writer.UID == cfg.Namespace.NamespaceUID {
				return empty, dborderowner.ErrDenied
			}
		}
		switch resource.kind {
		case "ValidatingAdmissionPolicyBinding":
			if !activeQualificationBinding(observed, policy.name) || cfg.Managed && !exactManagedQualificationBinding(observed, policy.name) {
				return empty, dborderowner.ErrDenied
			}
		case "RoleBinding":
			if cfg.Managed && !managedQualificationAccess(observed, cfg.GuardName, false) {
				return empty, dborderowner.ErrDenied
			}
		case "Role":
			if cfg.Managed && !exactManagedQualificationRole(observed) {
				return empty, dborderowner.ErrDenied
			}
		case "Deployment":
			if !activeQualificationOperator(observed, cfg.OperatorContainer, profile.OperatorImage) {
				return empty, dborderowner.ErrDenied
			}
		}
		recordQualificationResource(hash, resource, observed)
	}
	finalPolicy, err := read(policy)
	if err != nil || finalPolicy.Metadata.ResourceVersion != activePolicy.Metadata.ResourceVersion ||
		finalPolicy.Metadata.UID != activePolicy.Metadata.UID || !activeQualificationPolicy(finalPolicy) {
		return empty, dborderowner.ErrUnavailable
	}
	finalNamespace, err := read(namespace)
	if err != nil || finalNamespace.Metadata.ResourceVersion != activeNamespace.Metadata.ResourceVersion ||
		!activeQualificationNamespace(finalNamespace) || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	liveDigest := fmt.Sprintf("sha256:%x", hash.Sum(nil))
	if profile.AdmissionProfileDigest != "" && profile.AdmissionProfileDigest != liveDigest {
		return empty, dborderowner.ErrDenied
	}
	profile.AdmissionProfileDigest = liveDigest
	if _, err := dbordereffect.CNPGOrderPlanProfileDigest(profile); err != nil {
		return empty, err
	}
	return profile, nil
}

// ReadServerTLSSecretUID confirms the enrolled CA Secret lifetime and reads the
// dedicated server Secret UID from the authenticated Kubernetes API. A separate
// installed read credential needs named GET grants for both Secret names.
// PartialObjectMetadata keeps private data out of this response. Kubernetes
// authorizes full Secret reads with the same credential, so keep it in the
// trusted installation reader and separate it from the dry-run identity.
func (r *CNPGQualificationProfileReader) ReadServerTLSSecretUID(ctx context.Context, profile dbordereffect.CNPGOrderPlanProfile,
	order dborderowner.EffectOrder,
) (string, error) {
	if r == nil || r.client == nil || profile.Namespace != r.config.Namespace {
		return "", dborderowner.ErrInvalid
	}
	trust, err := dbordereffect.CNPGAccountServerTrustCoordinates(profile, order)
	if err != nil {
		return "", err
	}
	if r.config.ServerCA != nil {
		leaf, err := r.ReadServerCertificate(ctx, profile, order)
		if err != nil {
			return "", err
		}
		return leaf.Secret.Item.UID, nil
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	token, err := r.config.Credentials(ctx)
	if err != nil || ctx.Err() != nil || len(token) > 16<<10 || !qualificationToken.MatchString(token) {
		return "", dborderowner.ErrUnavailable
	}
	const accept = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
	ns := profile.Namespace.Namespace
	read := func(item dbordereffect.CNPGMaterialItem) (qualificationMetadata, error) {
		resource := qualificationResource{"v1", "Secret", "secrets", ns, item.Name, item.UID}
		observed, err := r.readAs(ctx, token, resource, accept, "meta.k8s.io/v1", "PartialObjectMetadata")
		if err != nil {
			return qualificationMetadata{}, err
		}
		if len(observed.Material) != 0 || len(observed.Status) != 0 || observed.Metadata.ResourceVersion == "0" {
			return qualificationMetadata{}, dborderowner.ErrDenied
		}
		return observed.Metadata, nil
	}
	if _, err := read(trust.CASecret); err != nil {
		return "", err
	}
	tls, err := read(trust.TLSSecret)
	if err != nil {
		return "", err
	}
	if tls.UID == trust.CASecret.UID || tls.UID == profile.Namespace.NamespaceUID {
		return "", dborderowner.ErrDenied
	}
	return tls.UID, nil
}

func (r *CNPGQualificationProfileReader) read(ctx context.Context, token string, resource qualificationResource) (qualificationObservation, error) {
	return r.readAs(ctx, token, resource, "application/json", resource.version, resource.kind)
}

func (r *CNPGQualificationProfileReader) readAs(ctx context.Context, token string, resource qualificationResource,
	accept, version, kind string,
) (qualificationObservation, error) {
	var result qualificationObservation
	endpoint := r.api
	endpoint.Path = resource.path()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return result, dborderowner.ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", accept)
	req.Header.Set("Cache-Control", "no-store")
	response, err := r.client.Do(req)
	if err != nil {
		return result, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" || response.StatusCode != http.StatusOK {
		return result, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxQualificationResource+1))
	if err != nil || len(raw) > maxQualificationResource || ctx.Err() != nil {
		return result, dborderowner.ErrUnavailable
	}
	canonical, err := jcs.Transform(raw)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(canonical, &fields) != nil || !jsonFieldsEqual(fields, "apiVersion", version) ||
		!jsonFieldsEqual(fields, "kind", kind) || json.Unmarshal(fields["metadata"], &result.Metadata) != nil {
		return qualificationObservation{}, dborderowner.ErrUnavailable
	}
	meta := result.Metadata
	if meta.Name != resource.name || meta.Namespace != resource.namespace || !jwsv1.ValidJTI(meta.UID) ||
		(resource.uid != "" && meta.UID != resource.uid) || meta.DeletionTimestamp != nil || meta.DeletionGracePeriodSeconds != nil ||
		meta.ResourceVersion == "" || len(meta.ResourceVersion) > 128 || meta.Generation < 0 {
		return qualificationObservation{}, dborderowner.ErrDenied
	}
	result.Status = fields["status"]
	if kind == "ValidatingWebhookConfiguration" {
		result.Raw = canonical
	}
	delete(fields, "status")
	delete(fields, "metadata")
	delete(fields, "apiVersion")
	delete(fields, "kind")
	result.Material = fields
	return result, nil
}

func jsonFieldsEqual(fields map[string]json.RawMessage, key, want string) bool {
	var actual string
	return json.Unmarshal(fields[key], &actual) == nil && actual == want
}

func recordQualificationResource(hash io.Writer, resource qualificationResource, observation qualificationObservation) {
	version := observation.Metadata.ResourceVersion
	if observation.Metadata.Generation > 0 {
		version = fmt.Sprint(observation.Metadata.Generation)
	}
	// The metadata generation governs spec-bearing resources. For other
	// resources, the exact resource version identifies their active revision.
	_ = json.NewEncoder(hash).Encode(struct {
		Path, Kind, UID, Revision string
		Labels                    map[string]string
		Material                  map[string]json.RawMessage
	}{resource.path(), resource.kind, observation.Metadata.UID, version, observation.Metadata.Labels, observation.Material})
}

func qualificationProfile(configMap qualificationObservation) (dbordereffect.CNPGOrderPlanProfile, bool, error) {
	var profile dbordereffect.CNPGOrderPlanProfile
	var immutable bool
	var binaryData map[string]json.RawMessage
	var data map[string]string
	if json.Unmarshal(configMap.Material["immutable"], &immutable) != nil || !immutable ||
		(len(configMap.Material["binaryData"]) > 0 && json.Unmarshal(configMap.Material["binaryData"], &binaryData) != nil) ||
		len(binaryData) != 0 || json.Unmarshal(configMap.Material["data"], &data) != nil || len(data) != 1 {
		return profile, false, dborderowner.ErrDenied
	}
	settings, installation := data["installation-profile.json"]
	if !installation {
		settings = data["profile.json"]
	}
	raw, err := jcs.Transform([]byte(settings))
	if err != nil || len(raw) == 0 || len(raw) > 16<<10 || raw[0] != '{' {
		return profile, false, dborderowner.ErrDenied
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil {
		return dbordereffect.CNPGOrderPlanProfile{}, false, dborderowner.ErrDenied
	}
	return profile, installation, nil
}

func activeQualificationNamespace(observed qualificationObservation) bool {
	var status map[string]json.RawMessage
	return json.Unmarshal(observed.Status, &status) == nil && jsonFieldsEqual(status, "phase", "Active")
}

func activeQualificationPolicy(observed qualificationObservation) bool {
	var status struct {
		ObservedGeneration int64
		TypeChecking       *struct{ ExpressionWarnings []json.RawMessage }
	}
	var spec map[string]json.RawMessage
	return observed.Metadata.Generation > 0 && json.Unmarshal(observed.Status, &status) == nil &&
		status.ObservedGeneration == observed.Metadata.Generation && status.TypeChecking != nil &&
		len(status.TypeChecking.ExpressionWarnings) == 0 && json.Unmarshal(observed.Material["spec"], &spec) == nil &&
		jsonFieldsEqual(spec, "failurePolicy", "Fail")
}

func activeQualificationBinding(observed qualificationObservation, policy string) bool {
	var binding struct {
		PolicyName        string
		ValidationActions []string
	}
	if json.Unmarshal(observed.Material["spec"], &binding) != nil || binding.PolicyName != policy {
		return false
	}
	slices.Sort(binding.ValidationActions)
	return slices.Equal(binding.ValidationActions, []string{"Audit", "Deny"})
}

func activeQualificationOperator(observed qualificationObservation, container, image string) bool {
	var spec struct {
		Template struct {
			Spec struct {
				Containers []struct{ Name, Image string }
			}
		}
	}
	var status struct {
		ObservedGeneration, AvailableReplicas int64
	}
	if observed.Metadata.Generation <= 0 || json.Unmarshal(observed.Status, &status) != nil ||
		status.ObservedGeneration != observed.Metadata.Generation || status.AvailableReplicas < 1 ||
		json.Unmarshal(observed.Material["spec"], &spec) != nil {
		return false
	}
	return slices.ContainsFunc(spec.Template.Spec.Containers, func(candidate struct{ Name, Image string }) bool {
		return candidate.Name == container && candidate.Image == image
	})
}
