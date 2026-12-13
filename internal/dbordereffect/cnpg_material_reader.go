// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/x509"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const cnpgMaterialAPIVersion = cnpgGroup + "/" + cnpgVersion

// CNPGMaterialReaderConfig enrolls one frozen material query and a dedicated
// Kubernetes reader. Give its credential named GET access to the target
// namespace, CNPG objects and Secrets, plus create on SelfSubjectReview. The
// read credential and API audit configuration must keep Secret bodies inside
// the installation trust boundary. ReadProfile independently measures the
// installed CNPG image, CRDs and admission profile with its own credential.
type CNPGMaterialReaderConfig struct {
	APIServer   CNPGWriterGuardAPIServer
	CAFile      string
	Timeout     time.Duration
	Target      CNPGMaterialQuery
	Reader      WriterIdentity
	Credentials func(context.Context, NamespaceTarget, WriterIdentity) (string, error)
	Profile     CNPGOrderPlanProfile
	ReadProfile func(context.Context) (CNPGOrderPlanProfile, error)
}

type CNPGMaterialReader struct {
	cfg    CNPGMaterialReaderConfig
	client *http.Client
}

func NewCNPGMaterialReader(cfg CNPGMaterialReaderConfig) (*CNPGMaterialReader, error) {
	_, profileErr := CNPGOrderPlanProfileDigest(cfg.Profile)
	if profileErr != nil || cfg.Profile.Namespace != cfg.Target.Namespace || !validCNPGMaterialTarget(cfg.Target, cfg.Profile.AccountCA) ||
		!cfg.APIServer.valid() || cfg.CAFile == "" || cfg.Timeout <= 0 || cfg.Timeout > cnpgWriterGuardMaxExchange ||
		!principal.MatchString(cfg.Reader.Username) || !jwsv1.ValidJTI(cfg.Reader.UID) || cfg.Credentials == nil || cfg.ReadProfile == nil ||
		cfg.Profile.Writer.Username == cfg.Reader.Username || cfg.Profile.Writer.UID == cfg.Reader.UID {
		return nil, dborderowner.ErrInvalid
	}
	for _, writer := range []WriterIdentity{cfg.Profile.AccountCA.CASecretWriter, cfg.Profile.AccountCA.TLSSecretWriter} {
		if writer.Username == cfg.Reader.Username || writer.UID == cfg.Reader.UID {
			return nil, dborderowner.ErrInvalid
		}
	}
	client, err := cnpgWriterGuardClient(cfg.APIServer, cfg.CAFile)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGMaterialReader{cfg: cfg, client: client}, nil
}

func validCNPGMaterialTarget(q CNPGMaterialQuery, accountCA CNPGAccountCAEnrollment) bool {
	if !observedNamespaceValid(q.Namespace) || !dnsLabel.MatchString(q.Cluster.Name+"-rw") || !objectName(q.Database.Name) ||
		!objectName(q.RuntimeRole.Name) || q.PasswordSecret != q.RuntimeRole.Name+"-password" || !objectName(q.PasswordSecret) ||
		!distinctMaterialUIDs(q.Namespace.NamespaceUID, q.Cluster.UID, q.Database.UID, q.RuntimeRole.UID) {
		return false
	}
	if accountCA == (CNPGAccountCAEnrollment{}) {
		return q.CASecret == q.Cluster.Name+"-ca" && q.CASecretUID == "" &&
			q.TLSSecret == (CNPGMaterialItem{}) && q.CASecret != q.PasswordSecret
	}
	return q.CASecret == accountCA.CASecret.Name && q.CASecretUID == accountCA.CASecret.UID &&
		q.TLSSecret.Name == q.Cluster.Name+cnpgAccountServerTLSSecretSuffix && q.CASecret != q.Cluster.Name+"-ca" &&
		q.CASecret != q.PasswordSecret && q.CASecret != q.TLSSecret.Name && q.PasswordSecret != q.TLSSecret.Name &&
		distinctMaterialUIDs(q.Namespace.NamespaceUID, q.Cluster.UID, q.Database.UID, q.RuntimeRole.UID, q.CASecretUID, q.TLSSecret.UID)
}

// ReadCurrent reads named live objects in the enrolled namespace lifetime.
// Native status and controller references here are inputs to the material
// authority. The authority independently authenticates and protects writers.
func (r *CNPGMaterialReader) ReadCurrent(ctx context.Context, q CNPGMaterialQuery) (CNPGMaterialCurrent, error) {
	var empty CNPGMaterialCurrent
	if r == nil || r.client == nil || ctx == nil || q != r.cfg.Target {
		return empty, dborderowner.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	token, err := r.authenticate(ctx)
	if err != nil {
		return empty, err
	}
	clusterObject, raw, err := r.readObject(ctx, token, "Cluster", q.Cluster)
	if err != nil {
		return empty, err
	}
	cluster, ok := decodeCNPGMaterialCluster(clusterObject, raw, q)
	if !ok {
		return empty, ErrUnresolvedCNPGMaterial
	}
	databaseObject, raw, err := r.readObject(ctx, token, "Database", q.Database)
	if err != nil {
		return empty, err
	}
	database, ok := decodeCNPGMaterialDatabase(databaseObject, raw, q.Cluster.Name)
	if !ok {
		return empty, ErrUnresolvedCNPGMaterial
	}
	roleObject, raw, err := r.readObject(ctx, token, "DatabaseRole", q.RuntimeRole)
	if err != nil {
		return empty, err
	}
	role, ok := decodeCNPGMaterialRole(roleObject, raw, q)
	if !ok {
		return empty, ErrUnresolvedCNPGMaterial
	}

	password, _, err := r.readSecret(ctx, token, cnpgMaterialPassword, CNPGMaterialRevision{
		Item: CNPGMaterialItem{Name: q.PasswordSecret}, ResourceVersion: role.PasswordVersion,
	})
	if err != nil {
		return empty, err
	}
	ca, _, err := r.readSecret(ctx, token, cnpgMaterialCA, CNPGMaterialRevision{
		Item: CNPGMaterialItem{Name: q.CASecret, UID: q.CASecretUID},
	})
	if err != nil {
		return empty, err
	}
	var tls CNPGMaterialSecret
	uids := []string{q.Namespace.NamespaceUID, q.Cluster.UID, q.Database.UID, q.RuntimeRole.UID,
		password.Revision.Item.UID, ca.Revision.Item.UID}
	if q.TLSSecret != (CNPGMaterialItem{}) {
		tls, _, err = r.readSecret(ctx, token, cnpgMaterialTLS, CNPGMaterialRevision{Item: q.TLSSecret})
		if err != nil {
			return empty, err
		}
		uids = append(uids, tls.Revision.Item.UID)
	}
	if !distinctMaterialUIDs(uids...) || !r.liveNamespace(ctx, token) {
		return empty, ErrUnresolvedCNPGMaterial
	}
	measuredAt := time.Now()
	if !role.PasswordExpiry.IsZero() && !measuredAt.Before(role.PasswordExpiry) {
		return empty, ErrUnresolvedCNPGMaterial
	}
	return CNPGMaterialCurrent{
		Namespace: q.Namespace, Reader: r.cfg.Reader, Cluster: cluster, Database: database, RuntimeRole: role,
		PasswordSecret: password, CASecret: ca, TLSSecret: tls, MeasuredAt: measuredAt,
	}, nil
}

// ReadSecrets uses most-recent GETs and accepts only the exact UID and
// resourceVersion at which the authority verified provenance for each Secret.
func (r *CNPGMaterialReader) ReadSecrets(ctx context.Context, q CNPGMaterialSecretQuery) (CNPGMaterialSecrets, error) {
	var empty CNPGMaterialSecrets
	if r == nil || r.client == nil || ctx == nil || !r.matchesSecretQuery(q) {
		return empty, dborderowner.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	token, err := r.authenticate(ctx)
	if err != nil {
		return empty, err
	}

	var result CNPGMaterialSecrets
	delivered := false
	defer func() {
		if !delivered {
			clear(result.Username)
			clear(result.Password)
			clear(result.PublicCA)
			clear(result.PublicTLSCertificate)
		}
	}()
	_, data, err := r.readSecret(ctx, token, cnpgMaterialPassword, q.PasswordSecret)
	if err != nil {
		return empty, err
	}
	result.Username = decodeCNPGSecretValue(data, "username", 63)
	result.Password = decodeCNPGSecretValue(data, "password", 4096)
	if !cnpgSQLName.Match(result.Username) || !validCNPGPassword(result.Password) {
		return empty, ErrUnresolvedCNPGMaterial
	}
	_, data, err = r.readSecret(ctx, token, cnpgMaterialCA, q.CASecret)
	if err != nil {
		return empty, err
	}
	result.PublicCA = decodeCNPGSecretValue(data, "ca.crt", 64<<10)
	_, root, ok := publicCNPGCA(result.PublicCA, time.Now())
	if !ok {
		return empty, ErrUnresolvedCNPGMaterial
	}
	if q.TLSSecret != (CNPGMaterialRevision{}) {
		_, data, err = r.readSecret(ctx, token, cnpgMaterialTLS, q.TLSSecret)
		if err != nil {
			return empty, err
		}
		result.PublicTLSCertificate = decodeCNPGSecretValue(data, "tls.crt", 64<<10)
		host := r.cfg.Target.Cluster.Name + "-rw." + q.Namespace.Namespace + ".svc"
		roots := x509.NewCertPool()
		roots.AddCert(root)
		if _, _, ok := cnpgPublicServerCertificate(result.PublicTLSCertificate, host, roots, time.Now()); !ok {
			return empty, ErrUnresolvedCNPGMaterial
		}
	}
	if !r.liveNamespace(ctx, token) {
		return empty, ErrUnresolvedCNPGMaterial
	}
	result.Query, result.Reader, result.MeasuredAt = q, r.cfg.Reader, time.Now()
	delivered = true
	return result, nil
}

func (r *CNPGMaterialReader) matchesSecretQuery(q CNPGMaterialSecretQuery) bool {
	t := r.cfg.Target
	if q.Namespace != t.Namespace || q.PasswordSecret.Item.Name != t.PasswordSecret || q.CASecret.Item.Name != t.CASecret ||
		!validMaterialRV(q.PasswordSecret.ResourceVersion) || !validMaterialRV(q.CASecret.ResourceVersion) ||
		(t.CASecretUID != "" && t.CASecretUID != q.CASecret.Item.UID) {
		return false
	}
	uids := []string{t.Namespace.NamespaceUID, t.Cluster.UID, t.Database.UID, t.RuntimeRole.UID,
		q.PasswordSecret.Item.UID, q.CASecret.Item.UID}
	if t.TLSSecret != (CNPGMaterialItem{}) {
		return q.TLSSecret.Item == t.TLSSecret && validMaterialRV(q.TLSSecret.ResourceVersion) &&
			distinctMaterialUIDs(append(uids, t.TLSSecret.UID)...)
	}
	return q.TLSSecret == (CNPGMaterialRevision{}) && distinctMaterialUIDs(uids...)
}

// authenticate uses one captured bearer for the identity review and every GET
// in the batch. Matching only the enrollment in config would accept a replaced
// or overprivileged credential without establishing its native identity.
func (r *CNPGMaterialReader) authenticate(ctx context.Context) (string, error) {
	if ctx.Err() != nil {
		return "", ErrUnresolvedCNPGMaterial
	}
	profile, err := r.cfg.ReadProfile(ctx)
	if err != nil || ctx.Err() != nil || profile != r.cfg.Profile {
		return "", ErrUnresolvedCNPGMaterial
	}
	token, err := r.cfg.Credentials(ctx, r.cfg.Target.Namespace, r.cfg.Reader)
	if err != nil || ctx.Err() != nil || len(token) > maxCNPGWriterBearerBytes || !cnpgWriterBearer.MatchString(token) {
		return "", ErrUnresolvedCNPGMaterial
	}
	const path = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
	const body = `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`
	review := r.exchange(ctx, token, http.MethodPost, path, strings.NewReader(body), http.StatusCreated)
	status, _ := review["status"].(map[string]any)
	identity, _ := status["userInfo"].(map[string]any)
	if review["apiVersion"] != "authentication.k8s.io/v1" || review["kind"] != "SelfSubjectReview" ||
		identity["username"] != r.cfg.Reader.Username || identity["uid"] != r.cfg.Reader.UID || !r.liveNamespace(ctx, token) {
		return "", ErrUnresolvedCNPGMaterial
	}
	return token, nil
}

func (r *CNPGMaterialReader) liveNamespace(ctx context.Context, token string) bool {
	ns := r.cfg.Target.Namespace
	object := r.exchange(ctx, token, http.MethodGet, "/api/v1/namespaces/"+ns.Namespace, nil, http.StatusOK)
	item := CNPGMaterialItem{Name: ns.Namespace, UID: ns.NamespaceUID}
	_, ok := decodeCNPGMaterialObject(object, "v1", "Namespace", "", item)
	status, _ := object["status"].(map[string]any)
	return ok && status["phase"] == "Active" && ctx.Err() == nil
}

func (r *CNPGMaterialReader) readObject(ctx context.Context, token, kind string, item CNPGMaterialItem) (CNPGMaterialObject, map[string]any, error) {
	namespace := r.cfg.Target.Namespace.Namespace
	path := "/apis/" + cnpgMaterialAPIVersion + "/namespaces/" + namespace + "/" + cnpgResource(kind) + "/" + item.Name
	object := r.exchange(ctx, token, http.MethodGet, path, nil, http.StatusOK)
	snapshot, ok := decodeCNPGMaterialObject(object, cnpgMaterialAPIVersion, kind, namespace, item)
	if !ok || snapshot.Generation <= 0 {
		return CNPGMaterialObject{}, nil, ErrUnresolvedCNPGMaterial
	}
	return snapshot, object, nil
}

// A GET without resourceVersion asks kube-apiserver for its most recent state.
// Comparing the returned opaque resourceVersion avoids asking for an old
// cached revision or relying on ordering between resourceVersions.
func (r *CNPGMaterialReader) exchange(ctx context.Context, token, method, path string, body io.Reader, wantStatus int) map[string]any {
	req, err := http.NewRequestWithContext(ctx, method, r.cfg.APIServer.Origin+path, body)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Cache-Control", "no-store")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = nil
	}
	response, err := r.client.Do(req)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	media, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	charset, hasCharset := params["charset"]
	if response.StatusCode != wantStatus || err != nil || media != "application/json" ||
		(hasCharset && !strings.EqualFold(charset, "utf-8")) || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > maxReviewSize {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReviewSize+1))
	defer clear(raw)
	if err != nil || ctx.Err() != nil {
		return nil
	}
	return jsonObject(raw)
}
